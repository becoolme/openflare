//! Bounded post-commit garbage collection of superseded DO snapshot
//! objects. Kept apart from the placement-record CAS code; the keep set
//! includes the current and previous committed snapshots, an accepted
//! transfer baseline, and every unexpired pinned pre-deploy snapshot.

use super::{
    parse_snap_key, placement_key, ManifestDoPlacement, PlacementScope, SnapRef,
    SNAP_GC_MAX_DELETES_PER_PASS,
};
use of_objstore::StoreError;

fn record_pin_bytes_metric(scope: &PlacementScope, rec: &super::PlacementRecord) {
    let bytes = rec
        .pre_deploy_pins
        .iter()
        .fold(0u64, |sum, p| sum.saturating_add(p.snapshot.bytes));
    crate::metrics::registry().set(
        "of_host_do_pre_deploy_pin_bytes",
        &[
            ("tenant", scope.tenant.as_str()),
            ("class", scope.class_key.as_str()),
        ],
        bytes as f64,
    );
}

impl ManifestDoPlacement {
    /// The per-delete guard for `gc_superseded_snapshots` (the same
    /// re-check shape as `do_wal::gc_segments`' `holds_lease`).
    fn snap_gc_still_current(&self, scope: &PlacementScope, cur: &SnapRef, fenced: bool) -> bool {
        match self.get(scope) {
            Ok(Some((rec, _))) => Self::rec_names_commit(&rec, &self.holder, cur, fenced),
            _ => false,
        }
    }

    /// Issue #421: bounded GC of superseded DO snapshot objects,
    /// run after a successful snapshot commit.
    ///
    /// Retention: the just-committed snapshot, the previously
    /// committed snapshot (a reader one commit behind stays
    /// readable, and it is the WAL replay anchor generation before
    /// the current baseline), any operator-accepted baseline pinned
    /// on the current record, and every unexpired pre-deploy pin
    /// (#1307). Expired pre-deploy pins are stripped from the record
    /// in a guarded CAS before the sweep. Everything strictly older —
    /// same epoch or prior epochs, including uploads whose commit
    /// failed — is deleted. Never deleted:
    /// - objects of a NEWER epoch (a successor that fenced us out;
    ///   the `do_wal::gc_segments` rule),
    /// - objects with `(epoch, seq)` newer than the just-committed
    ///   snapshot under our epoch (an in-flight upload whose commit
    ///   has not landed yet; a failed same-epoch upload is reaped
    ///   once a later commit passes its seq),
    /// - keys that do not parse as snapshot objects of this class.
    ///
    /// `(epoch, seq)` compares epoch-first, so a successor on a
    /// slower clock (seq below its predecessor's) is still newer.
    /// The record is re-read before every delete: if it no longer
    /// names this commit, the pass aborts and the newer commit's GC
    /// owns the sweep. Best-effort by design — the commit already
    /// landed, so GC failures never fail it; leftovers are retried
    /// on the next successful commit, at most
    /// [`SNAP_GC_MAX_DELETES_PER_PASS`] deletes per pass.
    pub(super) fn gc_superseded_snapshots(
        &self,
        scope: &PlacementScope,
        cur: &SnapRef,
        prev: Option<&SnapRef>,
        fenced: bool,
    ) {
        let now = self.now_ms();
        // Fresh read: confirm the record still names this commit and
        // fold any accepted baseline + active pins into the keep set.
        let (mut rec, etag) = match self.get(scope) {
            Ok(Some(v)) => v,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(
                    class_key = %scope.class_key, error = %e,
                    "do snapshot gc: record re-read failed; skipping pass"
                );
                return;
            }
        };
        if rec.pre_deploy_pins.iter().any(|p| p.expires_at_ms <= now) {
            let mut cleaned = rec.clone();
            cleaned.pre_deploy_pins.retain(|p| p.expires_at_ms > now);
            let body = match serde_json::to_vec(&cleaned) {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!(
                        class_key = %scope.class_key, error = %e,
                        "do snapshot gc: record encode failed; skipping pass"
                    );
                    return;
                }
            };
            match of_objstore::block_on_store(self.store.put_if_match(
                &placement_key(&scope.class_key),
                &etag,
                &body,
            )) {
                Ok(_) => rec = cleaned,
                Err(StoreError::PreconditionFailed) => return,
                Err(e) => {
                    tracing::warn!(
                        class_key = %scope.class_key, error = %e,
                        "do snapshot gc: pin prune CAS failed; retry next commit"
                    );
                    return;
                }
            }
        }
        // Both byte gauges follow the freshest record read even when this
        // commit was already superseded: expiry pruning lands in this CAS,
        // and migration/departing/manual snapshots do not pass through the
        // periodic actor or pre-deploy driver that otherwise publish them.
        if let Some(snap) = &rec.snapshot {
            crate::metrics::registry().set(
                "of_host_do_snapshot_class_bytes",
                &[
                    ("tenant", scope.tenant.as_str()),
                    ("class", scope.class_key.as_str()),
                ],
                snap.bytes as f64,
            );
        }
        record_pin_bytes_metric(scope, &rec);
        let accepted = rec.accepted_baseline;
        if !Self::rec_names_commit(&rec, &self.holder, cur, fenced) {
            return; // superseded already — the newer commit GCs
        }
        let cur_id = (cur.epoch, cur.seq);
        let mut keep: Vec<(u64, u64)> = vec![cur_id];
        if let Some(p) = prev {
            keep.push((p.epoch, p.seq));
        }
        if let Some(acc) = accepted {
            keep.push((acc.epoch, acc.seq));
        }
        for p in &rec.pre_deploy_pins {
            if p.expires_at_ms > now {
                keep.push((p.snapshot.epoch, p.snapshot.seq));
            }
        }
        let class_prefix = format!("do/{}/", scope.class_key);
        let children =
            match of_objstore::block_on_store(self.store.list_children(&class_prefix, "/")) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(
                        class_key = %scope.class_key, error = %e,
                        "do snapshot gc: epoch listing failed; retry next commit"
                    );
                    return;
                }
            };
        // A truncated child listing only defers unseen epoch dirs to
        // the next pass — every delete below is decided from the
        // known keep set, never from listing completeness.
        let mut attempts = 0usize;
        let mut deleted = 0usize;
        for cp in &children.common_prefixes {
            if attempts >= SNAP_GC_MAX_DELETES_PER_PASS {
                break;
            }
            let Some(rest) = cp.strip_prefix(&class_prefix) else {
                continue;
            };
            let Ok(epoch) = rest.trim_end_matches('/').parse::<u64>() else {
                continue; // wal/ and any non-epoch directory
            };
            if epoch > cur.epoch {
                continue; // successor epoch — never touched
            }
            let page = match of_objstore::block_on_store(self.store.list(cp)) {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(
                        class_key = %scope.class_key, error = %e,
                        "do snapshot gc: epoch listing failed; retry next commit"
                    );
                    continue;
                }
            };
            for entry in page.entries {
                if attempts >= SNAP_GC_MAX_DELETES_PER_PASS {
                    break;
                }
                if entry.key == cur.manifest_key
                    || prev.is_some_and(|p| entry.key == p.manifest_key)
                {
                    continue;
                }
                let Some(id) = parse_snap_key(&scope.class_key, &entry.key) else {
                    continue;
                };
                if id >= cur_id || keep.contains(&id) {
                    continue;
                }
                // Re-check before every delete: a fence or a newer
                // commit landing mid-pass aborts the sweep — a
                // stale holder must never delete a successor's
                // snapshot stream (RV-R24, as in `gc_segments`).
                if !self.snap_gc_still_current(scope, cur, fenced) {
                    if deleted > 0 {
                        tracing::info!(
                            class_key = %scope.class_key,
                            epoch = cur.epoch, seq = cur.seq, deleted,
                            "do snapshot gc aborted mid-pass (record moved)"
                        );
                    }
                    return;
                }
                attempts += 1;
                match of_objstore::block_on_store(self.store.delete(&entry.key)) {
                    Ok(()) => deleted += 1,
                    Err(e) => {
                        tracing::warn!(
                            class_key = %scope.class_key, key = %entry.key, error = %e,
                            "do snapshot gc delete failed; retry next commit"
                        );
                    }
                }
            }
        }
        if deleted > 0 {
            tracing::info!(
                class_key = %scope.class_key,
                epoch = cur.epoch, seq = cur.seq, deleted,
                "do snapshot gc removed superseded snapshot objects"
            );
        }
    }
}
