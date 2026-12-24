//! Durable Object directory sweep and stat, and final-pending marker upkeep.

use super::*;

impl Actor {
    /// P3c-1 `delete` stage: sweep stale entries under the tenant DO
    /// dir — class dirs no live spec declares (deleted_classes or
    /// DO→none) and worker dirs of workers no longer in the spec.
    /// Invariants: never runs while a DO-capable generation is still
    /// draining (its sqlite files would be deleted under it); keep-set
    /// is the SERVING spec's declared uniqueKeys — never desired's, so
    /// a failed switch never orphans the live classes' data. Entries
    /// named `<uniqueKey>.epoch` are the P3c-2 placement leases —
    /// kept iff their class survives. Idempotent; failures are
    /// metric'd and retried every monitor tick. Issue #415: on top
    /// of the serving keep-set, a tombstone NEVER destroys a worker
    /// or class the desired spec currently declares — the plane
    /// re-sends the old incarnation's tombstone after re-creation,
    /// and superseded entries are pruned before sweeping.
    pub(in crate::supervisor) fn maybe_sweep_do_dirs(&mut self) {
        if self.state != TenantState::Ready || self.draining.iter().any(|g| g.had_do_storage) {
            return;
        }
        self.prune_superseded_deletions();
        let Some(dir) = self.do_tenant_dir.clone() else {
            return;
        };
        // #432: snapshot the sweep's keep sets up front — the marker
        // cleanup below needs `&mut self`, which cannot coexist with a
        // borrow of `self.active` across the read_dir loop.
        let Some(active) = &self.active else {
            return;
        };
        let live_workers: std::collections::BTreeSet<String> =
            active.spec.worker_endpoints.keys().cloned().collect();
        let keep: std::collections::BTreeMap<String, Vec<String>> = active
            .spec
            .do_storage
            .as_ref()
            .map(|d| d.worker_classes.clone())
            .unwrap_or_default();
        let Ok(workers) = std::fs::read_dir(&dir) else {
            return;
        };
        for entry in workers.flatten() {
            let worker_dir = entry.path();
            let name = entry.file_name();
            let Some(worker_id) = name.to_str() else {
                continue;
            };
            if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            if !live_workers.contains(worker_id) {
                // Issue #415: a worker the DESIRED spec declares is
                // a re-created incarnation (the serving generation
                // may not have caught up yet) — a stale whole-worker
                // tombstone must never wipe its dir. (Pruning above
                // already dropped its `""` licence; this is the
                // explicit fail-closed form of the same rule.)
                if self.worker_declared(worker_id) {
                    // #432: the worker is declared again (a re-created
                    // incarnation) — stale Stop-episode Final markers
                    // for classes it still declares are not departures;
                    // clear them instead of leaving a retry behind.
                    self.clear_stale_final_pending_markers(worker_id, &worker_dir);
                    crate::metrics::registry().inc(
                        "of_host_do_sweep_retained_total",
                        &[("kind", "worker")],
                        1.0,
                    );
                    continue;
                }
                // RV-R53: a worker that left the spec is destroyed ONLY
                // when the control plane signed a tombstone for it —
                // capacity eviction, exclusion, poisoning and stale
                // specs all RETAIN the dir (undeploy ≠ not-serving).
                let tombstoned = self
                    .do_deletions
                    .get(worker_id)
                    .is_some_and(|s| s.contains(""));
                if !tombstoned {
                    crate::metrics::registry().inc(
                        "of_host_do_sweep_retained_total",
                        &[("kind", "worker")],
                        1.0,
                    );
                    continue;
                }
                // Worker removed from the spec — its DO data is the
                // `delete` lifecycle: remove the whole worker dir
                // (idempotent; the worker's own segment prevents
                // touching another worker).
                // RV-R24: EXCEPT while a departing `Final` snapshot is
                // still pending — that class dir is the ONLY remaining
                // copy of the data. Bulk-deleting it here would strand
                // the transfer target on a stale or missing baseline
                // and let `service_departing_snapshots` release the
                // held lease into a fence-in. An in-memory pending
                // entry OR the on-disk `.final-snap-pending` marker
                // both count (read_dir order/restart windows), and
                // markers also re-seed the retry set — same contract
                // as the live-worker branch below. Skipping the WHOLE
                // worker dir is deliberate fail-closed: the pending
                // entry bounds the retention (the dir leaves once the
                // Final commits), while partial deletion could orphan
                // lease siblings or marker evidence.
                let mut has_pending = self
                    .departing_snap_pending
                    .keys()
                    .any(|(w, _)| w == worker_id);
                let now_ms = wall_now_ms();
                if let Ok(entries) = std::fs::read_dir(&worker_dir) {
                    for e in entries.flatten() {
                        let n = e.file_name();
                        let Some(cname) = n.to_str() else {
                            continue;
                        };
                        if let Some(key) = cname.strip_suffix(FINAL_PENDING_SUFFIX) {
                            has_pending = true;
                            Self::reseed_final_pending(
                                &mut self.departing_snap_pending,
                                &self.tenant_id,
                                &worker_dir,
                                worker_id,
                                key,
                                &e.path(),
                                now_ms,
                            );
                        }
                    }
                }
                if has_pending {
                    crate::metrics::registry().inc(
                        "of_host_do_sweep_skipped_total",
                        &[("kind", "skipped_pending")],
                        1.0,
                    );
                    tracing::warn!(
                        tenant = %self.tenant_id,
                        worker = worker_id,
                        "do storage worker dir kept — departing final snapshot still pending"
                    );
                    continue;
                }
                // #446: remember the class dirs so their workflow
                // tombstone dirs are removed with the worker dir.
                let mut wf_keys: Vec<String> = Vec::new();
                if let Ok(entries) = std::fs::read_dir(&worker_dir) {
                    for e in entries.flatten() {
                        if !e.file_type().is_ok_and(|t| t.is_dir()) {
                            continue;
                        }
                        if let Some(k) = e.file_name().to_str() {
                            if k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()) {
                                wf_keys.push(k.to_string());
                            }
                        }
                    }
                }
                match std::fs::remove_dir_all(&worker_dir) {
                    Ok(()) => {
                        crate::metrics::registry().inc(
                            "of_host_do_dir_deletes_total",
                            &[("kind", "worker")],
                            1.0,
                        );
                        tracing::info!(
                            tenant = %self.tenant_id,
                            worker = worker_id,
                            "do storage worker dir removed (worker undeployed)"
                        );
                        for k in &wf_keys {
                            crate::wf_delete::remove_class_tombstones(
                                &self.deps.wf_tomb_dir,
                                &self.tenant_id,
                                k,
                            );
                        }
                    }
                    Err(e) => {
                        crate::metrics::registry().inc("of_host_do_sweep_failures_total", &[], 1.0);
                        tracing::warn!(
                            tenant = %self.tenant_id,
                            worker = worker_id,
                            %e,
                            "do storage worker dir removal failed"
                        );
                    }
                }
                continue;
            }
            let keep_keys: &[String] = keep.get(worker_id).map(|v| v.as_slice()).unwrap_or(&[]);
            let Ok(classes) = std::fs::read_dir(&worker_dir) else {
                continue;
            };
            for class_entry in classes.flatten() {
                let cname = class_entry.file_name();
                let Some(cname) = cname.to_str() else {
                    continue;
                };
                let now_ms = wall_now_ms();
                // DO1-r2 P1-1: quarantined transfer sources carry a
                // `.since` retention marker — the dir stays until the
                // configured window lapses (operator recovery), and a
                // missing/corrupt marker RESTARTS the window rather
                // than deleting evidence early. #444: a later
                // quarantine of the same key is a separate generation
                // `<key>.xfer-quarantine.<n>` with its own marker, so
                // each copy expires on its own clock.
                if crate::do_transfer::is_quarantine_dir_name(cname) {
                    let retention = self
                        .deps
                        .do_snap
                        .as_ref()
                        .map(|s| s.xfer_quarantine_ms)
                        .unwrap_or(7 * 24 * 3600 * 1000);
                    let age = crate::do_transfer::quarantine_age_ms(&worker_dir, cname, now_ms);
                    match age {
                        Some(a) if a >= retention => {
                            match crate::do_transfer::expire_quarantine(&worker_dir, cname) {
                                Ok(()) => {
                                    crate::metrics::registry().inc(
                                        "of_host_do_dir_deletes_total",
                                        &[("kind", "quarantine-expired")],
                                        1.0,
                                    );
                                    tracing::warn!(
                                        tenant = %self.tenant_id,
                                        worker = worker_id,
                                        entry = cname,
                                        "do quarantine retention expired; fenced source removed"
                                    );
                                }
                                Err(e) => {
                                    // The parent and its marker are
                                    // retained (siblings are removed
                                    // first), so the next pass retries
                                    // instead of skipping forever.
                                    crate::metrics::registry().inc(
                                        "of_host_do_sweep_failures_total",
                                        &[],
                                        1.0,
                                    );
                                    tracing::warn!(
                                        tenant = %self.tenant_id,
                                        worker = worker_id,
                                        entry = cname,
                                        %e,
                                        "do quarantine expiry failed; retained for retry"
                                    );
                                }
                            }
                        }
                        Some(_) => {}
                        None => {
                            crate::do_transfer::mark_quarantine(&worker_dir, cname);
                        }
                    }
                    continue;
                }
                if cname.contains(crate::do_transfer::QUARANTINE_SUFFIX) {
                    // `.since` marker / `-sib-*` siblings — their life
                    // is decided with the parent quarantine entry.
                    continue;
                }
                // DO1-r2: `.final-snap-pending` markers re-seed the
                // retry set after a restart AND keep themselves — the
                // marker is cleared only when the baseline commits.
                // #432: EXCEPT when the class is still desired under
                // this worker (a stale Stop-episode marker): stand the
                // retry down at the sweep, before any service pass can
                // upload `Final` from the live dir.
                if let Some(key) = cname.strip_suffix(FINAL_PENDING_SUFFIX) {
                    let scope = crate::do_placement::PlacementScope {
                        tenant: self.tenant_id.clone(),
                        worker: worker_id.to_string(),
                        class_key: key.to_string(),
                        class_dir: worker_dir.join(key),
                    };
                    if self.stand_down_still_desired(&scope) {
                        continue;
                    }
                    Self::reseed_final_pending(
                        &mut self.departing_snap_pending,
                        &self.tenant_id,
                        &worker_dir,
                        worker_id,
                        key,
                        &class_entry.path(),
                        now_ms,
                    );
                    continue;
                }
                // `<uniqueKey>` dirs and their sibling lease files
                // (`<key>.epoch`, `<key>.lease-epoch`) survive iff the
                // class is still declared — the suffix table is the
                // single source shared with both writers.
                let key = crate::do_placement::lease_entry_class_key(cname);
                // Serving keep-set first (a failed switch never
                // orphans live classes), then issue #415: a class
                // the desired spec declares is never tombstone-
                // purged either (re-created worker whose switch
                // has not installed yet).
                if keep_keys.iter().any(|k| k == key) || self.class_declared(worker_id, key) {
                    continue;
                }
                // DO1: a departing class whose final snapshot is still
                // pending is NOT garbage — it is the only remaining
                // copy until a baseline lands. The on-disk marker is
                // checked too: read_dir order is arbitrary, so the
                // class dir may be visited BEFORE the marker that
                // would seed the pending entry.
                if self
                    .departing_snap_pending
                    .contains_key(&(worker_id.to_string(), key.to_string()))
                    || worker_dir
                        .join(format!("{key}{FINAL_PENDING_SUFFIX}"))
                        .exists()
                {
                    continue;
                }
                // RV-R53: only a signed tombstone authorizes destroying
                // a class entry — anything else that left the spec
                // (excluded worker, stale snapshot) is retained.
                let tombstoned = self
                    .do_deletions
                    .get(worker_id)
                    .is_some_and(|s| s.contains("") || s.contains(key));
                if !tombstoned {
                    // MIG-17c: count the CLASS entry once — sibling
                    // lease/epoch/replay-marker files (`cname != key`
                    // after suffix mapping) follow the class's fate
                    // and are not classes themselves.
                    if cname == key {
                        crate::metrics::registry().inc(
                            "of_host_do_sweep_retained_total",
                            &[("kind", "class")],
                            1.0,
                        );
                    }
                    continue;
                }
                let path = class_entry.path();
                let removed = if path.is_dir() {
                    std::fs::remove_dir_all(&path)
                } else {
                    std::fs::remove_file(&path)
                };
                match removed {
                    Ok(()) => {
                        crate::metrics::registry().inc(
                            "of_host_do_dir_deletes_total",
                            &[("kind", "class")],
                            1.0,
                        );
                        tracing::info!(
                            tenant = %self.tenant_id,
                            worker = worker_id,
                            entry = cname,
                            "do storage stale class entry removed"
                        );
                        // #446: the class dir itself (not a sibling
                        // marker) takes its workflow tombstone dir
                        // with it.
                        if cname == key {
                            crate::wf_delete::remove_class_tombstones(
                                &self.deps.wf_tomb_dir,
                                &self.tenant_id,
                                key,
                            );
                        }
                    }
                    Err(e) => {
                        crate::metrics::registry().inc("of_host_do_sweep_failures_total", &[], 1.0);
                        tracing::warn!(
                            tenant = %self.tenant_id,
                            worker = worker_id,
                            %e,
                            "do storage stale class entry removal failed"
                        );
                    }
                }
            }
        }
    }

    /// DO1-r2/RV-R24: seed the bounded retry entry for a
    /// `<key>.final-snap-pending` marker found by the sweep — shared
    /// by the live-worker and removed-worker branches. The marker is
    /// cleared only when the baseline commits; a missing class dir
    /// does NOT seed an entry (there is no data left to upload —
    /// `service_departing_snapshots` owns the vanished-dir
    /// escalation for entries already pending).
    fn reseed_final_pending(
        pending: &mut std::collections::BTreeMap<(String, String), DepartingPending>,
        tenant_id: &str,
        worker_dir: &Path,
        worker_id: &str,
        key: &str,
        marker_path: &Path,
        now_ms: u64,
    ) {
        let pair = (worker_id.to_string(), key.to_string());
        let dir = worker_dir.join(key);
        if pending.contains_key(&pair) || !dir.is_dir() {
            return;
        }
        let body = std::fs::read_to_string(marker_path).unwrap_or_default();
        let mut it = body.split_whitespace();
        let epoch = it.next().and_then(|v| v.parse().ok()).unwrap_or(0);
        let is_transfer = it.next() == Some("transfer");
        pending.insert(
            pair,
            DepartingPending {
                scope: crate::do_placement::PlacementScope {
                    tenant: tenant_id.to_string(),
                    worker: worker_id.to_string(),
                    class_key: key.to_string(),
                    class_dir: dir,
                },
                epoch,
                first_failed_ms: now_ms,
                next_retry_at: Instant::now(),
                attempts: 0,
                exhausted: false,
                is_transfer,
                dir_missing: false,
                empty_ok: false,
            },
        );
    }

    /// P3c-1: per-worker DO storage stats — bounded recursive stat of
    /// `<workerDir>/<uniqueKey>` (capped entry count so a pathological
    /// namespace can't stall the monitor loop).
    pub(super) fn stat_do_dirs(&mut self) {
        const MAX_STAT_ENTRIES: usize = 100_000;
        let Some(active) = &self.active else {
            return;
        };
        let Some(do_spec) = &active.spec.do_storage else {
            return;
        };
        let r = crate::metrics::registry();
        for (worker_id, keys) in &do_spec.worker_classes {
            let mut bytes: u64 = 0;
            let mut objects: u64 = 0;
            let mut entries_seen: usize = 0;
            'outer: for key in keys {
                let class_dir = do_spec.tenant_dir.join(worker_id).join(key);
                let mut stack = vec![class_dir];
                while let Some(d) = stack.pop() {
                    let Ok(rd) = std::fs::read_dir(&d) else {
                        continue;
                    };
                    for e in rd.flatten() {
                        entries_seen += 1;
                        if entries_seen > MAX_STAT_ENTRIES {
                            break 'outer;
                        }
                        let Ok(meta) = e.metadata() else {
                            continue;
                        };
                        if meta.is_dir() {
                            stack.push(e.path());
                        } else {
                            bytes += meta.len();
                            if e.file_name().to_string_lossy().ends_with(".sqlite") {
                                objects += 1;
                            }
                        }
                    }
                }
            }
            r.set(
                "of_host_do_storage_bytes",
                &[("tenant", &self.tenant_id), ("worker", worker_id.as_str())],
                bytes as f64,
            );
            r.set(
                "of_host_do_objects",
                &[("tenant", &self.tenant_id), ("worker", worker_id.as_str())],
                objects as f64,
            );
        }
    }

    /// #432: clear stale `.final-snap-pending` markers in `worker_dir`
    /// whose class the current desired spec still declares under
    /// `worker_id` (see [`Self::stand_down_still_desired`]); markers
    /// for classes that really left the spec are left to re-seed.
    fn clear_stale_final_pending_markers(&mut self, worker_id: &str, worker_dir: &Path) {
        let Ok(entries) = std::fs::read_dir(worker_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Some(key) = name.strip_suffix(FINAL_PENDING_SUFFIX) else {
                continue;
            };
            let scope = crate::do_placement::PlacementScope {
                tenant: self.tenant_id.clone(),
                worker: worker_id.to_string(),
                class_key: key.to_string(),
                class_dir: worker_dir.join(key),
            };
            let _ = self.stand_down_still_desired(&scope);
        }
    }
}
