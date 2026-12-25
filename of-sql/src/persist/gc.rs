//! Bounded object-store orphan GC and snapshot retention (issues #394, #848, #1392).
//!
//! Runs off the writer lock. Checkpoints queue their database id for an
//! immediate post-commit pass; the periodic timer also discovers idle
//! databases so Time Travel window expiry and the retained-baseline byte
//! budget converge without a further commit.

use super::{
    epoch_for_lsn, parse_seg_name, parse_snap_meta_lsn, parse_snap_name, EpochSpan, GcReport,
    OrphanGcRoundReport, Persister, GC_PASS_PAUSE, MAX_GC_DELETES_PER_PASS,
    MAX_GC_PASSES_PER_ROUND, SNAP_RETENTION,
};
use crate::timeline;
use std::collections::{BTreeMap, HashSet};

impl Persister {
    /// Issue #394: queue this database for a bounded background orphan-GC sweep.
    ///
    /// Called after a successful checkpoint manifest CAS (and safe to call
    /// repeatedly): the set coalesces requests, and the sweeper re-reads the
    /// current manifest before each round, so a queued request never pins a
    /// stale committed head.
    pub fn schedule_orphan_gc(&self, database_id: &str) {
        let mut pending = self
            .pending_orphan_gc
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        pending.schedule(database_id);
    }

    /// Drain up to `max_databases` of this Persister's queued orphan-GC work
    /// (issues #394, #848 and #1392).
    ///
    /// Queued post-checkpoint databases are drained first. If the database
    /// budget is not exhausted, idle databases discovered under this
    /// Persister's prefix are examined round-robin so expired Time Travel
    /// windows and the retained-baseline byte budget converge on the timer
    /// without a further write. Each database is GC'd against a freshly read
    /// manifest; passes loop until the per-database round bound or until no
    /// deleteable object remains. Ids beyond `max_databases` stay queued, and
    /// work left over is queued again behind them for the next sweep.
    pub fn gc_pending_orphans(&self, max_databases: usize) -> OrphanGcRoundReport {
        let (pending, deferred) = {
            let mut queued = self
                .pending_orphan_gc
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut pending = Vec::new();
            for _ in 0..max_databases {
                let Some(database_id) = queued.pop_front() else {
                    break;
                };
                pending.push(database_id);
            }
            (pending, queued.len())
        };
        let popped = pending.len();
        let mut out = OrphanGcRoundReport {
            requeued: deferred,
            ..OrphanGcRoundReport::default()
        };
        let mut seen: HashSet<String> = HashSet::with_capacity(popped);
        for database_id in pending {
            seen.insert(database_id.clone());
            self.gc_orphan_database(&database_id, &mut out);
        }
        let remaining = max_databases.saturating_sub(popped);
        if remaining > 0 {
            self.gc_discovered_orphans(&mut seen, remaining, &mut out);
        }
        out
    }

    /// Examine one database's manifest and run bounded orphan/snapshot GC.
    fn gc_orphan_database(&self, database_id: &str, out: &mut OrphanGcRoundReport) {
        // Reading the manifest is billable work even when the database has
        // since vanished or been tombstoned, so every examined id consumes
        // part of the round's database budget.
        out.databases += 1;
        let manifest = match self.read_manifest_doc(database_id) {
            Ok(Some(m)) => m,
            // No manifest left (dropped/reclaimed): nothing to collect.
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(
                    db = %database_id,
                    error = %e,
                    "orphan gc manifest read failed; retry next round"
                );
                self.schedule_orphan_gc(database_id);
                out.requeued += 1;
                return;
            }
        };
        if manifest.tombstone {
            return;
        }
        let baseline_lsn = manifest.snapshot.as_ref().map(|s| s.lsn).unwrap_or(0);
        let rep = self.gc_orphans_until_clean(
            database_id,
            manifest.lsn,
            &manifest.chain,
            baseline_lsn,
            true,
        );
        out.deleted += rep.deleted;
        out.failed += rep.failed;
        if rep.has_more_work() {
            self.schedule_orphan_gc(database_id);
            out.requeued += 1;
        }
    }

    /// Discover idle databases under this Persister's prefix and examine up
    /// to `remaining` of them, starting after the persisted round-robin
    /// cursor. `seen` excludes databases already examined this round; ids
    /// already queued for post-checkpoint GC are left for the queue.
    fn gc_discovered_orphans(
        &self,
        seen: &mut HashSet<String>,
        remaining: usize,
        out: &mut OrphanGcRoundReport,
    ) -> usize {
        let candidates = self.discover_database_ids();
        if candidates.is_empty() {
            return 0;
        }
        let cursor = self
            .discovery_cursor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let start = match cursor {
            Some(last) => match candidates.binary_search(&last) {
                Ok(i) => (i + 1) % candidates.len(),
                Err(i) => i % candidates.len(),
            },
            None => 0,
        };
        let mut examined = 0usize;
        let mut last = None;
        for offset in 0..candidates.len() {
            if examined >= remaining {
                break;
            }
            let database_id = &candidates[(start + offset) % candidates.len()];
            if seen.contains(database_id) || self.orphan_gc_queued(database_id) {
                continue;
            }
            seen.insert(database_id.clone());
            self.gc_orphan_database(database_id, out);
            examined += 1;
            last = Some(database_id.clone());
        }
        if let Some(last) = last {
            *self
                .discovery_cursor
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(last);
        }
        examined
    }

    fn orphan_gc_queued(&self, database_id: &str) -> bool {
        self.pending_orphan_gc
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ids
            .contains(database_id)
    }

    /// List database ids under this Persister's object-key prefix.
    fn discover_database_ids(&self) -> Vec<String> {
        let prefix = format!("{}/", self.kind.object_prefix());
        let page = match of_objstore::block_on_store(self.store.list_children(&prefix, "/")) {
            Ok(page) => page,
            Err(e) => {
                tracing::warn!(
                    kind = self.kind.object_prefix(),
                    error = %e,
                    "orphan gc database discovery listing failed; retry next round"
                );
                return Vec::new();
            }
        };
        if page.truncated {
            tracing::warn!(
                kind = self.kind.object_prefix(),
                "orphan gc database discovery listing truncated"
            );
        }
        let mut ids: Vec<String> = page
            .common_prefixes
            .into_iter()
            .filter_map(|prefix_key| {
                let id = prefix_key.strip_prefix(&prefix)?.strip_suffix('/')?;
                crate::paths::validate_id_for_kind(self.kind, id)
                    .is_ok()
                    .then(|| id.to_string())
            })
            .collect();
        ids.sort();
        ids.dedup();
        ids
    }

    fn gc_orphans_until_clean(
        &self,
        database_id: &str,
        committed_lsn: u64,
        chain: &[EpochSpan],
        baseline_lsn: u64,
        live: bool,
    ) -> GcReport {
        let mut total = GcReport::default();
        for pass in 0..MAX_GC_PASSES_PER_ROUND {
            let this_pass =
                self.gc_orphans_pass(database_id, committed_lsn, chain, baseline_lsn, live);
            // Decide from this pass alone: a truncated listing is only worth
            // re-listing when this pass deleted something.
            let keep_going = this_pass.continues_passes();
            total.merge_pass(this_pass);
            crate::metrics::orphan_objects(
                self.kind.object_prefix(),
                database_id,
                total.orphan_objects,
                total.orphan_bytes,
            );
            if !keep_going {
                break;
            }
            if pass + 1 < MAX_GC_PASSES_PER_ROUND {
                std::thread::sleep(GC_PASS_PAUSE);
            }
        }
        total
    }

    /// Orphan object GC: list `db/{id}/`.
    /// - `.seg`: not on the chain / beyond committed / already covered by the baseline snapshot (`lsn <=
    ///   baseline_lsn`, snapshot semantics equivalent) -> delete.
    /// - `.snap`: only delete old baseline snapshots with `lsn < baseline_lsn` -- the baseline itself
    ///   and an in-flight snapshot (lsn >= baseline) are never touched (an in-flight uploader is finalized by the manifest CAS;
    ///   deleting it would leave restore without a baseline).
    /// RV-R66: per-pass deletion cap (bounded); the remainder is left for the next pass (deletion is idempotent).
    /// Deletion failures are no longer silent -- counted in `GcReport.failed` with a warn, retried next round.
    /// Note: this GC keeps only a bounded window (the newest [`SNAP_RETENTION`] snapshots and the
    /// segments above the older one). It is not a time-window PITR and does not retain history for
    /// an arbitrarily lagging follower; beyond the window recovery is a fresh bootstrap.
    ///
    /// This is the single-pass, offline form used by tests and callers that already
    /// stopped the writer; it treats segments beyond `committed_lsn` as orphans.
    pub fn gc_orphans(
        &self,
        database_id: &str,
        committed_lsn: u64,
        chain: &[EpochSpan],
        baseline_lsn: u64,
    ) -> GcReport {
        self.gc_orphans_pass(database_id, committed_lsn, chain, baseline_lsn, false)
    }

    /// Live orphan GC: like [`Self::gc_orphans`], but a segment newer than
    /// `committed_lsn` is kept. A writer that stays up uploads a segment before
    /// its manifest CAS, so deleting above the committed head would race that
    /// publish and leave an acknowledged commit without its segment.
    pub fn gc_orphans_live(
        &self,
        database_id: &str,
        committed_lsn: u64,
        chain: &[EpochSpan],
        baseline_lsn: u64,
    ) -> GcReport {
        self.gc_orphans_pass(database_id, committed_lsn, chain, baseline_lsn, true)
    }

    fn gc_orphans_pass(
        &self,
        database_id: &str,
        committed_lsn: u64,
        chain: &[EpochSpan],
        baseline_lsn: u64,
        live: bool,
    ) -> GcReport {
        let mut rep = GcReport {
            passes: 1,
            ..GcReport::default()
        };
        let prefix = format!("{}/{database_id}/", self.kind.object_prefix());
        // best-effort GC: work with whatever page was obtained, a truncated page is used as normal too
        // (unlisted objects are collected next round; deleting a missing key is idempotent anyway).
        let page = match self.store_list(&prefix) {
            Ok(p) => p,
            Err(e) => {
                rep.list_failed = true;
                tracing::warn!(db = %database_id, error = %e, "gc_orphans list failed; retry next pass");
                return rep;
            }
        };
        rep.list_truncated = page.truncated;
        // Keep the newest SNAP_RETENTION snapshots and every segment above the oldest kept
        // snapshot. A follower that is one checkpoint behind can then continue with the segment
        // chain instead of re-downloading the whole database. `baseline_lsn` remains the upper
        // bound (never delete a segment the current snapshot still needs).
        let mut snapshots: Vec<(u64, String, u64)> = page
            .entries
            .iter()
            .filter_map(|e| parse_snap_name(&e.key).map(|lsn| (lsn, e.key.clone(), e.size)))
            .collect();
        snapshots.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let legacy_kept_snapshots: HashSet<String> = snapshots
            .iter()
            .take(SNAP_RETENTION)
            .map(|(_, key, _)| key.clone())
            .collect();
        let mut protected_lsn = snapshots
            .iter()
            .take(SNAP_RETENTION)
            .map(|(lsn, _, _)| *lsn)
            .min()
            .unwrap_or(baseline_lsn)
            .min(baseline_lsn);
        // Time Travel retention: keep every snapshot inside the window, plus one baseline before
        // it so the oldest retained point remains restorable. Without metadata (older databases)
        // fall back to the bounded two-snapshot policy above.
        let mut time_travel_keep: Option<HashSet<u64>> = None;
        let mut time_travel_anchor_lsn: Option<u64> = None;
        if self.time_travel_retention_ms > 0 {
            match self.snapshot_metas(database_id) {
                Ok(metas) if !metas.is_empty() => {
                    let cutoff = self
                        .clock
                        .now_ms()
                        .saturating_sub(self.time_travel_retention_ms);
                    let mut kept: Vec<&(String, super::SnapshotMeta)> = metas
                        .iter()
                        .filter(|(_, m)| m.committed_at_ms >= cutoff)
                        .collect();
                    if kept.is_empty() {
                        if let Some(newest) = metas.first() {
                            kept.push(newest);
                        }
                    }
                    let oldest_kept = kept.iter().map(|(_, m)| m.lsn).min().unwrap();
                    let baseline = metas.iter().find(|(_, m)| m.lsn < oldest_kept);
                    let mut keep: HashSet<u64> = kept.iter().map(|(_, m)| m.lsn).collect();
                    if let Some((_, m)) = baseline {
                        keep.insert(m.lsn);
                        protected_lsn = m.lsn.min(baseline_lsn);
                        time_travel_anchor_lsn = Some(m.lsn);
                    } else {
                        protected_lsn = oldest_kept.saturating_sub(1).min(baseline_lsn);
                        time_travel_anchor_lsn = Some(oldest_kept);
                    }
                    // The manifest snapshot is always live even if its sidecar is missing/late.
                    keep.insert(baseline_lsn);
                    time_travel_keep = Some(keep);
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(db = %database_id, error = %e,
                    "time-travel GC could not read snapshot metadata; using bounded retention"),
            }
        }
        // Issue #1392: enforce the per-database retained-baseline byte budget.
        // The oldest retained baseline (which anchors the Time Travel window
        // or follower catch-up) and the current manifest baseline are never
        // dropped; other retained baselines are dropped oldest-first until the
        // retained bytes fit. Dropping snapshots inside the Time Travel window
        // is safe because `protected_lsn` stays at the anchor, so the segments
        // needed to replay older targets from it remain retained.
        let mut budget_dropped_lsns: HashSet<u64> = HashSet::new();
        if self.retained_snapshot_max_bytes > 0 {
            let mut retained_bytes = 0u64;
            let mut candidates: BTreeMap<u64, (u64, usize)> = BTreeMap::new();
            for (lsn, key, size) in &snapshots {
                let policy_kept = if let Some(keep) = &time_travel_keep {
                    *lsn > baseline_lsn || keep.contains(lsn)
                } else {
                    *lsn >= baseline_lsn || legacy_kept_snapshots.contains(key)
                };
                if !policy_kept || *lsn > baseline_lsn {
                    continue;
                }
                retained_bytes = retained_bytes.saturating_add(*size);
                let protected = *lsn == baseline_lsn
                    || (time_travel_keep.is_some() && time_travel_anchor_lsn == Some(*lsn));
                if *lsn < baseline_lsn && !protected {
                    let entry = candidates.entry(*lsn).or_insert((0, 0));
                    entry.0 = entry.0.saturating_add(*size);
                    entry.1 += 1;
                }
            }
            let mut dropped_snapshots = 0usize;
            let mut dropped_bytes = 0u64;
            while retained_bytes > self.retained_snapshot_max_bytes {
                let Some((&lsn, &(bytes, count))) = candidates.iter().next() else {
                    break;
                };
                candidates.remove(&lsn);
                budget_dropped_lsns.insert(lsn);
                retained_bytes = retained_bytes.saturating_sub(bytes);
                dropped_bytes = dropped_bytes.saturating_add(bytes);
                dropped_snapshots += count;
            }
            if dropped_snapshots > 0 {
                tracing::warn!(
                    db = %database_id,
                    kind = self.kind.object_prefix(),
                    budget_bytes = self.retained_snapshot_max_bytes,
                    retained_bytes,
                    dropped_snapshots,
                    dropped_bytes,
                    "retained snapshot byte budget forced early baseline drops"
                );
                crate::metrics::snapshot_budget_drops(
                    self.kind.object_prefix(),
                    database_id,
                    dropped_snapshots,
                );
            }
        }
        // Timeline chunks (issue #990): entries at or below `protected_lsn`
        // are covered by the retained snapshot/segment window, so chunks
        // ending there are collectable -- except the newest such chunk
        // (the straddler), whose entries bridge the gap between the last
        // collected point and the retained window. Without this the chunk
        // count grows forever (one per 16 commits) until the whole-prefix
        // listing bound truncates and every restore fails closed.
        let timeline_straddler: Option<u64> = page
            .entries
            .iter()
            .filter_map(|e| timeline::parse_chunk_lsn(&e.key))
            .filter(|last| *last <= protected_lsn)
            .max();
        let mut retained_snapshot_count = snapshots.len();
        let mut retained_snapshot_bytes: u64 = snapshots.iter().map(|(_, _, size)| *size).sum();
        for e in page.entries {
            let doomed = if e.key.ends_with(".seg") {
                match parse_seg_name(&e.key) {
                    Some((ep, lsn)) => {
                        let covered = epoch_for_lsn(chain, lsn) == Some(ep) && lsn <= committed_lsn;
                        // A live writer uploads a segment before its manifest CAS. Above the
                        // committed head the object may be that in-flight publish, so live GC
                        // never deletes it (the next round sees the advanced manifest).
                        let beyond_committed = live && lsn > committed_lsn;
                        !beyond_committed && (!covered || lsn <= protected_lsn)
                    }
                    None => false,
                }
            } else if e.key.ends_with(".snap") {
                match parse_snap_name(&e.key) {
                    Some(lsn) => match &time_travel_keep {
                        // Never touch a snapshot beyond the current manifest baseline (in-flight upload).
                        Some(keep) => {
                            lsn <= baseline_lsn
                                && (!keep.contains(&lsn) || budget_dropped_lsns.contains(&lsn))
                        }
                        None => {
                            lsn < baseline_lsn
                                && (!legacy_kept_snapshots.contains(&e.key)
                                    || budget_dropped_lsns.contains(&lsn))
                        }
                    },
                    None => false,
                }
            } else if e.key.contains("/snap-") && e.key.ends_with(".json") {
                match (parse_snap_meta_lsn(&e.key), &time_travel_keep) {
                    (Some(lsn), _) if lsn <= baseline_lsn && budget_dropped_lsns.contains(&lsn) => {
                        true
                    }
                    (Some(lsn), Some(keep)) => lsn <= baseline_lsn && !keep.contains(&lsn),
                    // Without Time Travel metadata is not managed by the legacy policy: it is
                    // tiny, and keeping it lets a later retention change use the history.
                    _ => false,
                }
            } else if timeline::is_chunk_key(&e.key) {
                match timeline::parse_chunk_lsn(&e.key) {
                    Some(last) => {
                        // A live writer uploads a chunk before its commits are
                        // covered by the manifest; never delete above the
                        // committed head in live mode (mirrors segments).
                        let beyond_committed = live && last > committed_lsn;
                        !beyond_committed
                            && last <= protected_lsn
                            && Some(last) != timeline_straddler
                    }
                    None => false,
                }
            } else {
                false
            };
            if !doomed {
                continue;
            }
            if rep.deleted + rep.failed >= MAX_GC_DELETES_PER_PASS {
                rep.deferred += 1;
                rep.orphan_objects += 1;
                rep.orphan_bytes += e.size;
                continue;
            }
            match self.store_delete(&e.key) {
                Ok(_) => {
                    rep.deleted += 1;
                    if e.key.ends_with(".snap") {
                        retained_snapshot_count = retained_snapshot_count.saturating_sub(1);
                        retained_snapshot_bytes = retained_snapshot_bytes.saturating_sub(e.size);
                    }
                }
                Err(err) => {
                    rep.failed += 1;
                    rep.orphan_objects += 1;
                    rep.orphan_bytes += e.size;
                    tracing::warn!(db = %database_id, error = %err, "gc_orphans delete failed; retry next round");
                }
            }
        }
        crate::metrics::retained_snapshots(
            self.kind.object_prefix(),
            database_id,
            retained_snapshot_count,
            retained_snapshot_bytes,
        );
        rep
    }
}
