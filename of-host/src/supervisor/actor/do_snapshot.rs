//! Durable Object periodic and departing snapshots, WAL shipping, and freeze requests.

use super::*;

impl Actor {
    /// P3c-2: periodic epoch-fenced snapshot per active class lease.
    /// Upload + manifest commit are CAS-gated on the CURRENT epoch —
    /// a fenced/stale writer's upload can never be referenced (it
    /// becomes GC-eligible orphans). Interval + jitter come from
    /// `DoSnapCtx`; failures are metric'd and retried next tick.
    ///
    /// Issue #422: the snapshot itself (online backup of possibly
    /// tens of MB from a hot writer, plus the object upload) runs
    /// OFF the actor on `spawn_blocking` — previously it ran
    /// synchronously in this tick, so a backup that restarted on
    /// every writer commit blocked lease renewal until the lease
    /// lapsed and the DO lost its placement. At most one flight
    /// runs at a time; other due classes stay due and dispatch
    /// when it lands. The outcome returns as `Ev::DoSnapDone` and
    /// `on_do_snap_done` folds it into WAL labels / metrics /
    /// `do_snap_ok_at` exactly as the inline path used to. A flight
    /// older than `DO_SNAP_FLIGHT_TIMEOUT` is reported as stuck
    /// but kept (see `warn_stuck_do_snap_flight`). With no Tokio runtime current
    /// (synchronous unit-test contexts only) the upload runs inline
    /// through the same completion handling.
    pub(in crate::supervisor) fn service_do_snapshots(&mut self) {
        let Some(snap) = self.deps.do_snap.clone() else {
            return;
        };
        crate::do_snapshot::record_staging_bytes_metric(&snap.tmp_root);
        if self.pre_deploy.is_some() {
            return;
        }
        self.warn_stuck_do_snap_flight();
        let now_ms = wall_now_ms();
        let Some(active) = &mut self.active else {
            return;
        };
        self.do_snap_damaged
            .retain(|k| active.leases.iter().any(|l| l.scope.class_key == *k));
        // Inline-fallback completions, folded after the lease loop
        // (the `active` borrow is live during the loop).
        let mut inline_done: Vec<(
            String,
            Result<crate::do_placement_store::SnapRef, crate::do_snapshot::DoSnapOp>,
            Instant,
        )> = Vec::new();
        for l in active.leases.iter_mut() {
            if l.expires_at_ms >= u64::MAX / 4 {
                continue;
            }
            // WAL1: a broken stream (cap breach / lost frames) asks
            // for a new baseline NOW — the forced snapshot re-anchors
            // the chain; covered by snapshot bounds, not a hot loop.
            if let Some(wal) = &snap.wal {
                // A damaged database fails again however soon it is
                // retried, so it keeps to the regular interval.
                if !self.do_snap_damaged.contains(&l.scope.class_key)
                    && wal.take_needs_baseline(&l.scope.class_key)
                {
                    self.do_snap_due.insert(l.scope.class_key.clone(), 0);
                }
            }
            // A class seen for the first time (fresh lease, or any
            // lease after a host/supervisor restart — the map starts
            // empty) is scheduled one regular jittered interval from
            // now. Without this seed the class would never be due
            // unless WAL asked for a baseline, and the last committed
            // snapshot could stay arbitrarily old. Not "due now": that
            // would stampede the store on every host restart and
            // immediately supersede a just-restored/Final baseline.
            let due = *self
                .do_snap_due
                .entry(l.scope.class_key.clone())
                .or_insert_with(|| {
                    now_ms + snap.interval_ms + (self.deps.jitter)(snap.jitter_ms.max(1))
                });
            if now_ms < due {
                continue;
            }
            // One flight at a time: the class stays due (its due
            // time is NOT advanced) and dispatches on a later tick
            // once the in-flight snapshot lands.
            if self.do_snap_in_flight.is_some() {
                continue;
            }
            // Next due BEFORE the work — a slow/failed upload can't
            // hot-loop; jitter decoheres tenants sharing the store.
            let jitter = (self.deps.jitter)(snap.jitter_ms.max(1));
            self.do_snap_due.insert(
                l.scope.class_key.clone(),
                now_ms + snap.interval_ms + jitter,
            );
            let t0 = Instant::now();
            let seq = now_ms;
            // WAL1: re-label BEFORE the backup starts — frames past
            // image-start land under this baseline's seq.
            if let Some(wal) = &snap.wal {
                wal.on_snapshot_begin(&l.scope.class_key, seq);
            }
            // WAL1-r3 P0-B: {B,E} anchor recorded at image-taken —
            // after the backup's read txn closed, before commit.
            // Owned (`Arc`) so the blocking closure can carry it.
            let wal_img_hook: Option<Arc<dyn Fn() + Send + Sync>> = snap.wal.as_ref().map(|w| {
                let k = l.scope.class_key.clone();
                let w = w.clone();
                Arc::new(move || w.on_snapshot_image_taken(&k, seq)) as Arc<dyn Fn() + Send + Sync>
            });
            let scope = l.scope.clone();
            let epoch = l.epoch;
            let class_key = l.scope.class_key.clone();
            self.do_snap_seq += 1;
            let flight_seq = self.do_snap_seq;
            if tokio::runtime::Handle::try_current().is_ok() {
                let store = snap.store.clone();
                let placement = snap.placement.clone();
                let tmp_root = snap.tmp_root.clone();
                let hook = wal_img_hook.clone();
                let tx = self.ev_tx.clone();
                let ck = class_key.clone();
                let task = tokio::spawn(async move {
                    let joined = tokio::task::spawn_blocking(move || {
                        crate::do_snapshot::upload_snapshot(
                            &store,
                            &placement,
                            &scope,
                            epoch,
                            seq,
                            &tmp_root,
                            crate::do_placement_store::SnapKind::Periodic,
                            hook.as_deref(),
                        )
                    })
                    .await;
                    let result = match joined {
                        Ok(Ok(r)) => Ok(r),
                        Ok(Err(e)) => Err(e),
                        Err(e) => Err(crate::do_snapshot::DoSnapOp::Store(format!(
                            "snapshot task failed: {e}"
                        ))),
                    };
                    // `send().await`, never `try_send`: dropping this
                    // event on a full channel would leave a committed
                    // snapshot unacknowledged and its WAL label in
                    // limbo. The send only fails once the actor is
                    // gone, and then nothing is left to update.
                    let _ = tx
                        .send(Ev::DoSnapDone {
                            seq: flight_seq,
                            class_key: ck,
                            result,
                        })
                        .await;
                });
                self.do_snap_in_flight = Some(DoSnapFlight {
                    seq: flight_seq,
                    class_key,
                    started_at: t0,
                    task: Some(task),
                    stuck_warned: false,
                });
            } else {
                // No runtime to offload to (synchronous test
                // context): run inline, fold the completion below.
                let result = crate::do_snapshot::upload_snapshot(
                    &snap.store,
                    &snap.placement,
                    &scope,
                    epoch,
                    seq,
                    &snap.tmp_root,
                    crate::do_placement_store::SnapKind::Periodic,
                    wal_img_hook
                        .as_ref()
                        .map(|f| f.as_ref() as &(dyn Fn() + Send + Sync)),
                );
                inline_done.push((class_key, result, t0));
            }
        }
        for (class_key, result, t0) in inline_done {
            self.finish_do_snap(&snap, &class_key, result, t0);
        }
        self.update_do_snap_age_gauge(now_ms);
    }

    /// Issue #422: report a snapshot flight that has run longer than
    /// `DO_SNAP_FLIGHT_TIMEOUT`. The slot is deliberately NOT freed
    /// and the WAL label NOT rolled back: the blocking upload cannot
    /// be cancelled and may still commit its manifest at this seq,
    /// so treating it as failed would roll the label back under a
    /// committed baseline (frames emitted after that would never be
    /// adopted on replay) and could start a second, overlapping
    /// upload for the class. The flight is folded only by its own
    /// `Ev::DoSnapDone`, which is delivered losslessly.
    pub(in crate::supervisor) fn warn_stuck_do_snap_flight(&mut self) {
        let Some(f) = self.do_snap_in_flight.as_mut() else {
            return;
        };
        if f.stuck_warned || f.started_at.elapsed() < DO_SNAP_FLIGHT_TIMEOUT {
            return;
        }
        f.stuck_warned = true;
        crate::metrics::registry().inc(
            "of_host_do_snapshots_total",
            &[("tenant", &self.tenant_id), ("outcome", "stuck")],
            1.0,
        );
        tracing::warn!(
            tenant = %self.tenant_id,
            class = %f.class_key,
            elapsed_s = f.started_at.elapsed().as_secs(),
            "do periodic snapshot flight still running past its timeout; waiting for its result"
        );
    }

    /// Issue #422: fold one periodic-snapshot outcome into WAL
    /// labels, metrics and the ok-at schedule — the shared tail of
    /// the off-actor (`Ev::DoSnapDone`), inline-fallback and
    /// flight-expiry paths.
    fn finish_do_snap(
        &mut self,
        snap: &DoSnapCtx,
        class_key: &str,
        result: Result<crate::do_placement_store::SnapRef, crate::do_snapshot::DoSnapOp>,
        started_at: Instant,
    ) {
        match result {
            Ok(r) => {
                // WAL1: confirm baseline + bounded GC of covered
                // segments (seq < committed) and stale epochs.
                if let Some(wal) = &snap.wal {
                    wal.on_snapshot_committed(class_key, r.seq);
                    // RV-R24: GC deletes objects — run it only
                    // while THIS host still provably holds the
                    // lease at this epoch. The just-committed
                    // manifest is CAS-checked, but the window
                    // between commit and delete is exactly where a
                    // fence could land; a stale holder must never
                    // garbage-collect a successor's stream. The
                    // scope is rebuilt from the live leases: the
                    // flight's own scope is gone by landing time.
                    let placement = snap.placement.clone();
                    let epoch = r.epoch;
                    let scope = self
                        .active
                        .as_ref()
                        .and_then(|a| a.leases.iter().find(|l| l.scope.class_key == class_key))
                        .map(|l| l.scope.clone());
                    if let Some(scope) = scope {
                        wal.gc_segments(class_key, epoch, r.seq, move || {
                            matches!(
                                placement.record(&scope),
                                Ok(Some(rec))
                                    if rec.epoch == epoch
                                        && rec.holder == placement.holder()
                            )
                        });
                    }
                }
                self.do_snap_damaged.remove(class_key);
                self.do_snap_ok_at
                    .insert(class_key.to_string(), wall_now_ms());
                let r_m = crate::metrics::registry();
                r_m.inc(
                    "of_host_do_snapshots_total",
                    &[("tenant", &self.tenant_id), ("outcome", "ok")],
                    1.0,
                );
                r_m.set(
                    "of_host_do_snapshot_class_bytes",
                    &[("tenant", &self.tenant_id), ("class", class_key)],
                    r.bytes as f64,
                );
                r_m.observe(
                    "of_host_do_snapshot_bytes",
                    &[("tenant", &self.tenant_id), ("class", class_key)],
                    r.bytes as f64,
                );
                r_m.observe(
                    "of_host_do_snapshot_seconds",
                    &[("tenant", &self.tenant_id)],
                    started_at.elapsed().as_secs_f64(),
                );
            }
            Err(e) => {
                self.do_snap_damaged.remove(class_key);
                if matches!(e, crate::do_snapshot::DoSnapOp::Damaged(_)) {
                    self.do_snap_damaged.insert(class_key.to_string());
                }
                // WAL1-r2 P1-1: roll seg labels back to the still-
                // committed baseline — frames emitted under the
                // orphan label are never adopted, and a fresh
                // baseline is requested immediately.
                if let Some(wal) = &snap.wal {
                    wal.on_snapshot_failed(class_key);
                }
                crate::metrics::registry().inc(
                    "of_host_do_snapshots_total",
                    &[("tenant", &self.tenant_id), ("outcome", "failed")],
                    1.0,
                );
                tracing::warn!(
                    tenant = %self.tenant_id,
                    class = %class_key,
                    %e,
                    "do periodic snapshot failed"
                );
            }
        }
    }

    /// Issue #422: land an off-actor snapshot result. A result
    /// whose seq does not match the registered flight (from a
    /// superseded dispatch) is dropped.
    pub(in crate::supervisor) fn on_do_snap_done(
        &mut self,
        seq: u64,
        _class_key: &str,
        result: Result<crate::do_placement_store::SnapRef, crate::do_snapshot::DoSnapOp>,
    ) {
        if !self
            .do_snap_in_flight
            .as_ref()
            .is_some_and(|f| f.seq == seq)
        {
            return;
        }
        let flight = self.do_snap_in_flight.take().expect("seq matched");
        let Some(snap) = self.deps.do_snap.clone() else {
            return;
        };
        self.finish_do_snap(&snap, &flight.class_key, result, flight.started_at);
        self.service_pre_deploy();
    }

    /// Snapshot-age gauge (min across classes → worst-case
    /// staleness), refreshed on every snapshot service tick.
    fn update_do_snap_age_gauge(&self, now_ms: u64) {
        let mut worst = u64::MAX;
        for (k, ok_at) in &self.do_snap_ok_at {
            if self
                .active
                .as_ref()
                .is_some_and(|a| a.leases.iter().any(|l| &l.scope.class_key == k))
            {
                worst = worst.min(now_ms.saturating_sub(*ok_at));
            }
        }
        if worst != u64::MAX {
            crate::metrics::registry().set(
                "of_host_do_snapshot_age_seconds",
                &[("tenant", &self.tenant_id)],
                worst as f64 / 1000.0,
            );
        }
    }

    /// DO1-r2 P0-2a/P1-2 + issue #1019: bounded retry for
    /// departing-class `Final` snapshots, performed OFF the actor.
    /// Each entry waits out its own exponential backoff
    /// (`base * 2^attempts`, capped); failures warn, a crossing of
    /// `departing_max_ms` escalates to error ONCE (`final-exhausted`
    /// metric) but the entry — and for transfers the HELD lease —
    /// stays until the baseline lands or an operator intervenes.
    /// A fenced epoch (someone else provably owns the class) is
    /// terminal: the entry leaves the retry set, the source dir is
    /// QUARANTINED (P1-1 retention — fenced provenance is evidence,
    /// not garbage), and the marker clears. Success releases the
    /// held lease: commit ⇒ fence is now safe, the target's gate
    /// sees `kind=Final`.
    ///
    /// Issue #1019: the upload/commit itself runs on
    /// `spawn_blocking` (one flight per actor, like periodic
    /// snapshots) and lands as `Ev::DepartingSnapDone`; while a
    /// flight runs, lease renewals and every other actor duty keep
    /// ticking instead of stalling behind a sequential upload set.
    /// With no Tokio runtime current (synchronous unit-test
    /// contexts only) the upload runs inline through the same
    /// completion fold.
    pub(in crate::supervisor) fn service_departing_snapshots(&mut self) {
        if self.departing_snap_pending.is_empty() && self.departing_snap_in_flight.is_none() {
            return;
        }
        let Some(snap) = self.deps.do_snap.clone() else {
            self.departing_snap_pending.clear();
            return;
        };
        self.warn_stuck_departing_snap_flight();
        let now = Instant::now();
        let now_ms = wall_now_ms();
        let pending: Vec<(String, String)> = self.departing_snap_pending.keys().cloned().collect();
        for pair in pending {
            let Some(entry) = self.departing_snap_pending.get(&pair).cloned() else {
                continue;
            };
            // #409/#432: departing is computed from the CURRENT
            // desired spec, not from the Stop episode that created the
            // marker. A class still desired under the SAME worker (or
            // under a live same-worker generation) is home again:
            // uploading `Final` now would snapshot the live writer's
            // dir mid-write, and releasing the held lease would fence
            // the live generation. Stand down — drop the entry, the
            // marker, and the held copy WITHOUT fencing (the live
            // lease stays exactly as acquired). This also covers an
            // entry whose flight is already running: the fold finds
            // no pending entry and drops the result.
            if self.stand_down_still_desired(&entry.scope) {
                continue;
            }
            if now < entry.next_retry_at {
                continue;
            }
            // One flight at a time per actor; the in-flight entry
            // itself is folded by its own `Ev::DepartingSnapDone`.
            if self.departing_snap_in_flight.is_some() {
                continue;
            }
            let mut entry = entry;
            if !entry.scope.class_dir.is_dir() && !entry.empty_ok {
                // RV-R24: the pending source dir VANISHED before its
                // `Final` committed — the only copy is gone, so this
                // is NOT a completed lifecycle. Releasing the held
                // lease would let an acquirer fence into a missing or
                // stale baseline. Fail closed: keep the lease AND the
                // pending entry, escalate ONCE (metric + error), and
                // wait for the operator — a restored dir resumes the
                // normal retry path below.
                if !entry.dir_missing {
                    if let Some(stored) = self.departing_snap_pending.get_mut(&pair) {
                        stored.dir_missing = true;
                    }
                    crate::metrics::registry().inc(
                        "of_host_do_snapshots_total",
                        &[
                            ("tenant", &self.tenant_id),
                            ("outcome", "final-dir-missing"),
                        ],
                        1.0,
                    );
                    tracing::error!(
                        tenant = %self.tenant_id,
                        worker = %entry.scope.worker,
                        class = %entry.scope.class_key,
                        transfer = entry.is_transfer,
                        "do departing-class source dir VANISHED with final snapshot still pending; held lease kept — operator action required (fail closed)"
                    );
                }
                continue;
            }
            // Escalation ceiling: error-level once, keep retrying —
            // the held lease must NOT ride on an operator's latency.
            // (A dir that reappeared after a vanish clears the flag
            // when the entry is written back or removed below.)
            entry.dir_missing = false;
            if !entry.exhausted
                && now_ms.saturating_sub(entry.first_failed_ms) > snap.departing_max_ms
            {
                entry.exhausted = true;
                crate::metrics::registry().inc(
                    "of_host_do_snapshots_total",
                    &[("tenant", &self.tenant_id), ("outcome", "final-exhausted")],
                    1.0,
                );
                tracing::error!(
                    tenant = %self.tenant_id,
                    worker = %entry.scope.worker,
                    class = %entry.scope.class_key,
                    transfer = entry.is_transfer,
                    held_ms = now_ms.saturating_sub(entry.first_failed_ms),
                    "do departing-class final snapshot retries EXHAUSTED the configured window; lease still held — operator action required (data preserved)"
                );
            }
            // Persist the dir_missing/exhausted latches before the
            // flight: the fold writes attempts/backoff back onto the
            // STORED entry, so an unlatched re-escalation would log
            // the once-only error on every retry.
            if let Some(stored) = self.departing_snap_pending.get_mut(&pair) {
                stored.dir_missing = entry.dir_missing;
                stored.exhausted = entry.exhausted;
            }
            self.dispatch_departing_snap(&snap, &pair, &entry);
        }
    }

    /// Issue #1019: report a departing flight that has run longer
    /// than `DO_SNAP_FLIGHT_TIMEOUT` (warn once). The slot is NOT
    /// freed: the blocking upload cannot be cancelled and may still
    /// commit, so only its own `Ev::DepartingSnapDone` folds it —
    /// same contract as the periodic flight.
    fn warn_stuck_departing_snap_flight(&mut self) {
        let Some(f) = self.departing_snap_in_flight.as_mut() else {
            return;
        };
        if f.stuck_warned || f.started_at.elapsed() < DO_SNAP_FLIGHT_TIMEOUT {
            return;
        }
        f.stuck_warned = true;
        crate::metrics::registry().inc(
            "of_host_do_snapshots_total",
            &[("tenant", &self.tenant_id), ("outcome", "final-stuck")],
            1.0,
        );
        tracing::warn!(
            tenant = %self.tenant_id,
            worker = %f.pair.0,
            class = %f.pair.1,
            elapsed_s = f.started_at.elapsed().as_secs(),
            "do departing-class final snapshot flight still running past its timeout; waiting for its result"
        );
    }

    /// Issue #1019: dispatch ONE due departing entry off-actor.
    /// The pending entry stays in `departing_snap_pending` (with
    /// its marker + held lease) until the flight folds; a stale
    /// fold (entry stood down / removed meanwhile) is dropped.
    fn dispatch_departing_snap(
        &mut self,
        snap: &Arc<DoSnapCtx>,
        pair: &(String, String),
        entry: &DepartingPending,
    ) {
        debug_assert!(self.departing_snap_in_flight.is_none());
        let seq = wall_now_ms();
        let held = matches!(
            snap.placement.record(&entry.scope),
            Ok(Some(rec)) if rec.holder == snap.placement.holder()
        );
        self.departing_snap_seq += 1;
        let flight_seq = self.departing_snap_seq;
        let scope = entry.scope.clone();
        let epoch = entry.epoch;
        if tokio::runtime::Handle::try_current().is_ok() {
            let snap = snap.clone();
            let tx = self.ev_tx.clone();
            let pair = pair.clone();
            let flight_pair = pair.clone();
            let task = tokio::spawn(async move {
                let joined = tokio::task::spawn_blocking(move || {
                    departing_final_upload(&snap, &scope, epoch, seq, held)
                })
                .await;
                let result = match joined {
                    Ok(r) => r,
                    Err(e) => Err(format!("departing snapshot task failed: {e}")),
                };
                // `send().await`, never `try_send` (same rationale
                // as the periodic flight): dropping this event would
                // strand the pending entry + held lease forever.
                let _ = tx
                    .send(Ev::DepartingSnapDone {
                        seq: flight_seq,
                        pair,
                        result,
                    })
                    .await;
            });
            self.departing_snap_in_flight = Some(DepartingSnapFlight {
                seq: flight_seq,
                pair: flight_pair,
                epoch,
                started_at: Instant::now(),
                task: Some(task),
                stuck_warned: false,
            });
        } else {
            // No runtime to offload to (synchronous test context):
            // run inline, fold through the same completion path.
            self.departing_snap_in_flight = Some(DepartingSnapFlight {
                seq: flight_seq,
                pair: pair.clone(),
                epoch,
                started_at: Instant::now(),
                task: None,
                stuck_warned: false,
            });
            let result = departing_final_upload(snap, &scope, epoch, seq, held);
            self.on_departing_snap_done(flight_seq, pair, result);
        }
    }

    /// Issue #1019: fold one departing-flight outcome. Success
    /// removes the pending entry, clears the marker and releases
    /// the held lease; failure arms the bounded backoff retry (or
    /// the terminal-fenced quarantine path). First-attempt
    /// outcomes keep their original `final` / `final-failed`
    /// metric + log identity; later attempts are the retry ones.
    pub(in crate::supervisor) fn on_departing_snap_done(
        &mut self,
        seq: u64,
        pair: &(String, String),
        result: Result<u64, String>,
    ) {
        let flight_epoch = match self.departing_snap_in_flight.as_ref() {
            Some(f) if f.seq == seq && &f.pair == pair => f.epoch,
            _ => return, // stale flight (superseded dispatch)
        };
        self.departing_snap_in_flight.take();
        let Some(entry) = self.departing_snap_pending.get(pair).cloned() else {
            return; // stood down while the flight ran
        };
        // A result belongs only to the entry it was dispatched for: an
        // entry re-registered at another epoch while this flight ran
        // keeps its own pending state and retries on its own.
        if entry.epoch != flight_epoch {
            return;
        }
        // A committed `Final` completes the lifecycle even when the
        // class was re-declared while the upload ran: the launch gate
        // held the new generation off this class dir for the whole
        // flight (see `departing_flight_blocks_launch`), so the image
        // is of a quiescent dir, and releasing the held lease now
        // makes the gated launch acquire a fresh epoch on top of it —
        // the same order as the old synchronous upload. Only a failed
        // attempt stands down for a still-desired class.
        if result.is_err() && self.stand_down_still_desired(&entry.scope) {
            return;
        }
        let Some(snap) = self.deps.do_snap.clone() else {
            return;
        };
        match result {
            Ok(bytes) => {
                self.departing_snap_pending.remove(pair);
                clear_final_pending(&entry.scope);
                self.release_held_departing(pair);
                if entry.attempts == 0 {
                    crate::metrics::registry().inc(
                        "of_host_do_snapshots_total",
                        &[("tenant", &self.tenant_id), ("outcome", "final")],
                        1.0,
                    );
                    tracing::info!(
                        tenant = %self.tenant_id,
                        worker = %entry.scope.worker,
                        class = %entry.scope.class_key,
                        transfer = entry.is_transfer,
                        bytes = bytes,
                        empty = entry.empty_ok,
                        "do departing-class final snapshot committed"
                    );
                } else {
                    crate::metrics::registry().inc(
                        "of_host_do_snapshots_total",
                        &[("tenant", &self.tenant_id), ("outcome", "final-retried-ok")],
                        1.0,
                    );
                    tracing::info!(
                        tenant = %self.tenant_id,
                        class = %entry.scope.class_key,
                        attempts = entry.attempts,
                        "do departing-class final snapshot committed on retry"
                    );
                }
            }
            Err(e) => {
                // Terminal-fenced check: the epoch moved past us or
                // a DIFFERENT live holder owns it — no commit can
                // ever land on this entry's epoch again.
                let fenced_terminal = match snap.placement.record(&entry.scope) {
                    // The placement object itself is gone — this
                    // epoch can never commit again; keep the data
                    // in quarantine instead of retrying forever.
                    Ok(None) => true,
                    Ok(Some(rec)) => {
                        rec.epoch > entry.epoch
                            || (rec.epoch == entry.epoch
                                && !rec.holder.is_empty()
                                && rec.holder != snap.placement.holder())
                    }
                    Err(_) => false,
                };
                if fenced_terminal {
                    self.departing_snap_pending.remove(pair);
                    clear_final_pending(&entry.scope);
                    self.release_held_departing(pair);
                    crate::metrics::registry().inc(
                        "of_host_do_snapshots_total",
                        &[("tenant", &self.tenant_id), ("outcome", "final-fenced")],
                        1.0,
                    );
                    tracing::error!(
                        tenant = %self.tenant_id,
                        worker = %entry.scope.worker,
                        class = %entry.scope.class_key,
                        transfer = entry.is_transfer,
                        %e,
                        "do departing-class final snapshot fenced terminally; source dir quarantined for operator recovery"
                    );
                    // DO1-r3: quarantine ONLY when no live local
                    // generation re-owns this key. A delete→re-
                    // declare leaves a stale pending entry whose
                    // class_dir now IS the new writer's live dir —
                    // moving it would yank a live database out
                    // from under workerd. The reowned check is the
                    // same as `release_held_departing`'s.
                    if !self.do_class_key_reowned(&entry.scope.class_key) {
                        let worker_dir = entry.scope.class_dir.parent().map(|p| p.to_path_buf());
                        if let Some(wd) = worker_dir {
                            let tenant_dir = wd.parent().map(|p| p.to_path_buf());
                            if let Some(td) = tenant_dir {
                                let _ = crate::do_transfer::quarantine_src(
                                    &td,
                                    &entry.scope.worker,
                                    &entry.scope.class_key,
                                );
                            }
                        }
                    }
                    return;
                }
                let first_attempt = entry.attempts == 0;
                let mut entry = entry;
                entry.attempts += 1;
                let backoff = snap
                    .departing_retry_base_ms
                    .saturating_mul(1u64 << entry.attempts.min(20))
                    .min(snap.departing_retry_cap_ms);
                entry.next_retry_at = Instant::now() + Duration::from_millis(backoff);
                if first_attempt {
                    // Failure preservation: the pending entry + marker
                    // (written at classification) keep the source dir
                    // and the retry alive; the lease stays held.
                    crate::metrics::registry().inc(
                        "of_host_do_snapshots_total",
                        &[("tenant", &self.tenant_id), ("outcome", "final-failed")],
                        1.0,
                    );
                    tracing::error!(
                        tenant = %self.tenant_id,
                        worker = %entry.scope.worker,
                        class = %entry.scope.class_key,
                        transfer = entry.is_transfer,
                        %e,
                        "do departing-class final snapshot failed; pending retry (source dir kept, lease held for transfers)"
                    );
                } else {
                    crate::metrics::registry().inc(
                        "of_host_do_snapshots_total",
                        &[
                            ("tenant", &self.tenant_id),
                            ("outcome", "final-retry-failed"),
                        ],
                        1.0,
                    );
                    // P1-2: retry failures are warn (escalating to the
                    // once-only error at the exhaustion ceiling above).
                    tracing::warn!(
                        tenant = %self.tenant_id,
                        class = %entry.scope.class_key,
                        attempts = entry.attempts,
                        backoff_ms = backoff,
                        %e,
                        "do departing-class snapshot retry failed (still pending)"
                    );
                }
                self.departing_snap_pending.insert(pair.clone(), entry);
            }
        }
    }

    /// True when ANY live local generation (active, launching,
    /// awaiting DO leases, or still draining) holds a lease entry
    /// for `class_key` — i.e. the dir at that scope is (or will be)
    /// a live writer's storage and must never be fenced/quarantined.
    fn do_class_key_reowned(&self, class_key: &str) -> bool {
        self.active
            .as_ref()
            .is_some_and(|g| g.leases.iter().any(|x| x.scope.class_key == class_key))
            || self
                .pending
                .as_ref()
                .is_some_and(|p| p.leases.iter().any(|x| x.scope.class_key == class_key))
            || self
                .pending_do_leases
                .iter()
                .any(|x| x.scope.class_key == class_key)
            || self
                .draining
                .iter()
                .any(|g| g.leases.iter().any(|x| x.scope.class_key == class_key))
            // #409: an aborted-but-unreaped attempt still owns its
            // dirs until the reap service fences it.
            || self
                .dying_pending
                .iter()
                .any(|d| d.leases.iter().any(|x| x.scope.class_key == class_key))
    }

    /// #409: true when a live local generation (active, launching,
    /// pre-spawn leases, draining, or dying-unreaped) holds the
    /// class under the SAME worker — the dir at `scope` is that
    /// writer's live storage, so a stale departing-Final retry must
    /// stand down instead of snapshotting/releasing under it. The
    /// same-worker pin matters: a transfer destination under a
    /// DIFFERENT worker keeps the normal departing-Final retry.
    pub(super) fn do_class_same_worker_live(
        &self,
        scope: &crate::do_placement::PlacementScope,
    ) -> bool {
        let hit = |l: &DoLeaseEntry| {
            l.scope.worker == scope.worker && l.scope.class_key == scope.class_key
        };
        self.active
            .as_ref()
            .is_some_and(|g| g.leases.iter().any(hit))
            || self
                .pending
                .as_ref()
                .is_some_and(|p| p.leases.iter().any(hit))
            || self.pending_do_leases.iter().any(hit)
            || self.draining.iter().any(|g| g.leases.iter().any(hit))
            || self.dying_pending.iter().any(|d| d.leases.iter().any(hit))
    }

    /// Release a held departing lease after its `Final` baseline
    /// committed (or the entry went terminal). Fences ONLY when no
    /// live/pending/draining generation re-owns the key: a same-
    /// holder `acquire` reaffirms the SAME epoch for a same-cell
    /// destination worker, and fencing then would kill that live
    /// generation. When nothing local owns it (cross-cell handoff),
    /// the prompt dead-marker lets the target acquire epoch+1 over
    /// the guaranteed `kind=Final` baseline instead of waiting out
    /// the TTL.
    fn release_held_departing(&mut self, pair: &(String, String)) {
        if let Some(pos) = self
            .held_departing
            .iter()
            .position(|l| l.scope.worker == pair.0 && l.scope.class_key == pair.1)
        {
            let l = self.held_departing.remove(pos);
            if !self.do_class_key_reowned(&pair.1) {
                Self::release_leases(&*self.deps.placement, &self.tenant_id, &[l]);
            }
        }
    }

    /// P3c-2-r1: local-migration freeze — the admin path already
    /// CAS-committed the fence; this drains the request queue and
    /// kills the writer NOW instead of waiting for the next renew
    /// failure (the P0-2 dual-write window). Collateral: one workerd
    /// hosts the tenant's whole worker set — freezing one class downs
    /// the generation, which is the bounded stop-write window frozen
    /// migration promises. The post-kill retry loop re-acquires only
    /// when the reservation releases it.
    /// WAL1: drive per-class tailers each service pass. The
    /// replicator self-throttles (`tick_ms`) and self-cleans tails
    /// whose leases are gone (`retain`).
    pub(super) fn service_do_wal(&mut self) {
        let Some(snap) = self.deps.do_snap.clone() else {
            return;
        };
        let Some(wal) = snap.wal.clone() else {
            return;
        };
        let mut active = std::collections::HashSet::new();
        if let Some(a) = &self.active {
            for l in &a.leases {
                active.insert(l.scope.class_key.clone());
            }
        }
        // Departing classes keep their tails until `flush` runs
        // inside the final-snapshot path; pending-launch classes
        // were `start`ed right after the writer claim.
        for l in &self.held_departing {
            active.insert(l.scope.class_key.clone());
        }
        for l in &self.pending_do_leases {
            active.insert(l.scope.class_key.clone());
        }
        // MIG-17-r2 (H1): a CARRIED class keeps its tail across the
        // switch window — same epoch, same dir ⇒ the same-epoch
        // `(seq_label, lsn)` stream continues verbatim (no re-parse,
        // no coverage gap, no key collision). Dropping it here would
        // re-anchor a fresh tail that cannot emit under old labels
        // anyway (anchor gate), but keeping it preserves continuity.
        // A `carried_lost` entry stays OUT — its lease is voided.
        for l in &self.carried_leases {
            active.insert(l.scope.class_key.clone());
        }
        wal.retain(&active);
        for k in active {
            wal.tick(&k);
        }
    }

    pub(in crate::supervisor) fn service_do_freeze(&mut self) {
        let keys = self.runtime.take_do_freeze_requests();
        if keys.is_empty() {
            return;
        }
        let mut kill_active = false;
        let mut kill_draining: Vec<usize> = Vec::new();
        let mut kill_pending = false;
        for key in &keys {
            if self
                .active
                .as_ref()
                .is_some_and(|g| g.leases.iter().any(|l| &l.scope.class_key == key))
            {
                kill_active = true;
            }
            for (i, g) in self.draining.iter().enumerate() {
                if g.leases.iter().any(|l| &l.scope.class_key == key) {
                    kill_draining.push(i);
                }
            }
            // In-flight/pre-spawn writers hold the (now fenced) lease
            // and would open the class dir at launch-complete — the
            // freeze must abort them too, or the fenced writer comes
            // RIGHT BACK (a real dual-write window).
            // MIG-17-r2 (H2): carried + voided-carry pairs count too —
            // the pending launch would re-acquire (or fail closed on
            // `Carry::Lost`) a frozen class; aborting the attempt is
            // the enforced stop.
            if self
                .pending
                .as_ref()
                .is_some_and(|p| p.leases.iter().any(|l| &l.scope.class_key == key))
                || self
                    .pending_do_leases
                    .iter()
                    .any(|l| &l.scope.class_key == key)
                || self
                    .carried_leases
                    .iter()
                    .any(|l| &l.scope.class_key == key)
                || self.carried_lost.iter().any(|(_, k)| k == key)
                || self.probed.iter().any(|(l, _)| &l.scope.class_key == key)
            {
                kill_pending = true;
            }
        }
        if kill_pending {
            crate::metrics::registry().inc(
                "of_host_do_lease_lost_total",
                &[("tenant", &self.tenant_id), ("reason", "freeze")],
                1.0,
            );
            self.abort_pending();
            // Pre-spawn lease entries belong to the same aborted
            // attempt — release them so the reserved lease is not
            // held by a generation that will never exist.
            Self::release_leases(
                &*self.deps.placement,
                &self.tenant_id,
                &self.pending_do_leases,
            );
            self.pending_do_leases.clear();
        }
        if kill_active {
            crate::metrics::registry().inc(
                "of_host_do_lease_lost_total",
                &[("tenant", &self.tenant_id), ("reason", "freeze")],
                1.0,
            );
            self.lease_lost_kill_active();
        }
        for idx in kill_draining.into_iter().rev() {
            self.lease_lost_kill_draining(idx);
        }
    }

    /// DO1-r2: final epoch-fenced snapshot for leases that LEAVE this
    /// cell's ownership under the pending desired — a transferred
    /// class's key re-appears under a DIFFERENT worker (dst), and a
    /// deleted class disappears entirely. Runs from `on_exited`'s
    /// reap — AFTER the exit watcher proved the writer dead — so the
    /// snapshot includes every in-flight/alarm write, and commits
    /// while the generation still holds the lease (CAS-valid) so a
    /// target cell can never observe "released + no baseline".
    ///
    /// Returns the leases that must stay HELD (P0-2a): every
    /// departing class keeps its lease (renewed, never fencing)
    /// until its `Final` baseline lands — fencing early would let
    /// the target restore a periodic snapshot older than the data
    /// still sitting un-uploaded in the source dir. Issue #1019:
    /// this classification no longer uploads inline — each
    /// departing lease becomes a due pending entry whose first
    /// attempt dispatches off-actor on the next actor turn, and
    /// the returned hold covers that first flight too.
    ///
    /// A missing/empty class dir still commits a 0-file `Final`
    /// manifest when no baseline exists (honest "source had no data"
    /// — unblocks the target's fail-closed gate); an existing baseline
    /// is never clobbered by an empty commit.
    pub(in crate::supervisor) fn final_snapshot_departing(
        &mut self,
        leases: &[DoLeaseEntry],
    ) -> Vec<DoLeaseEntry> {
        let mut hold = Vec::new();
        let Some(snap) = self.deps.do_snap.clone() else {
            return hold;
        };
        let desired_workers: std::collections::BTreeMap<String, Vec<String>> = self
            .desired_spec
            .as_ref()
            .and_then(|s| s.do_storage.as_ref())
            .map(|d| d.worker_classes.clone())
            .unwrap_or_default();
        for l in leases {
            // Still owned here under the SAME worker — not departing.
            if desired_workers
                .get(&l.scope.worker)
                .is_some_and(|keys| keys.iter().any(|k| k == &l.scope.class_key))
            {
                continue;
            }
            // MIG-17-r3 (marker cleanup): this class leaves the cell
            // — drop any `wal-replay-pending` sibling bound to an OLD
            // writer epoch so a later same-name class on this worker
            // never sees a stale bind. Best-effort, before the
            // snapshot staging below (uses l.scope, whose class_dir
            // still points at the real cell dir).
            if let Err(e) = crate::do_snapshot::clear_replay_pending(&l.scope) {
                tracing::warn!(
                    tenant = %self.tenant_id,
                    class = %l.scope.class_key,
                    %e,
                    "do final snapshot: replay-pending marker clear failed (best-effort)"
                );
            }
            // Transfer = the KEY survives under a different worker;
            // delete = the key is gone entirely.
            let is_transfer = desired_workers.iter().any(|(w, keys)| {
                w != &l.scope.worker && keys.iter().any(|k| k == &l.scope.class_key)
            });
            let empty_dir = !crate::do_transfer::dir_nonempty(&l.scope.class_dir);
            if empty_dir {
                match snap.placement.snapshot_ref(&l.scope) {
                    Ok(Some(_)) => continue, // never clobber a real baseline with an empty commit
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!(
                            tenant = %self.tenant_id,
                            class = %l.scope.class_key,
                            %e,
                            "do final snapshot: placement read failed"
                        );
                        continue;
                    }
                }
            }
            // Issue #1019: register the departing `Final` as a due
            // pending entry instead of uploading inline on the
            // actor. The entry (attempts=0, due now) dispatches
            // off-actor via `service_departing_snapshots` on the
            // next actor turn (`next_wake` considers its retry
            // instant, so `on_exited` returns immediately); the
            // marker is written NOW so a crash mid-flight re-seeds
            // the retry after a restart, and the sweep keeps the
            // source dir while the entry is pending. The WAL tail
            // flush and empty-dir staging moved into the off-actor
            // upload (`departing_final_upload`).
            let now_ms = wall_now_ms();
            self.departing_snap_pending.insert(
                (l.scope.worker.clone(), l.scope.class_key.clone()),
                DepartingPending {
                    scope: l.scope.clone(),
                    epoch: l.epoch.0,
                    first_failed_ms: now_ms,
                    next_retry_at: Instant::now(),
                    attempts: 0,
                    exhausted: false,
                    is_transfer,
                    dir_missing: false,
                    empty_ok: empty_dir,
                },
            );
            mark_final_pending(&l.scope, l.epoch.0, is_transfer);
            // P0-2a: HOLD the lease — for EVERY departing class, not
            // only visible transfers. At drain time this cell cannot
            // distinguish "moved to another worker/tenant/cell" from
            // a plain delete (a cross-tenant transfer is invisible
            // in our desired map); holding is the safe default: the
            // record stays a live epoch owned by this cell (renewed
            // while the flight runs) until the `Final` baseline
            // lands, so no acquirer can fence in and serve a stale
            // or missing snapshot. A deleted class simply holds a
            // dead lease — bounded retry + TTL-bound lapse.
            hold.push(l.clone());
        }
        hold
    }
}
