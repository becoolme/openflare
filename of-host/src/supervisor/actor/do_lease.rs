//! Durable Object lease renewal, release, and lease-lost kills.

use super::*;

impl Actor {
    /// P3c-2: release held leases by fencing them — the holder is
    /// dead or dying, so the manifest gets a dead-marker at its
    /// epoch and the next acquirer takes `epoch+1` immediately
    /// instead of waiting out the lease TTL. Fencing a dead writer
    /// is safe by construction: writers at `<= epoch` are stale.
    pub(super) fn release_leases(
        placement: &dyn crate::do_placement::DoPlacement,
        tenant: &str,
        leases: &[DoLeaseEntry],
    ) {
        Self::release_leases_bounded(placement, tenant, leases, None);
    }

    /// MIG-10: bounded variant for the shutdown/abort path — stops
    /// fencing once `budget` is spent; whatever remains lapses by TTL
    /// (the unchanged crash semantic — TTL is never shortened to
    /// "optimize" recovery). Release failures are logged and never
    /// block exit.
    pub(in crate::supervisor) fn release_leases_bounded(
        placement: &dyn crate::do_placement::DoPlacement,
        tenant: &str,
        leases: &[DoLeaseEntry],
        budget: Option<Duration>,
    ) {
        let t0 = Instant::now();
        for (i, l) in leases.iter().enumerate() {
            if budget.is_some_and(|b| t0.elapsed() >= b) {
                tracing::warn!(
                    class = %l.scope.class_key,
                    remaining = leases.len() - i,
                    "do lease release budget spent; remainder lapses by TTL"
                );
                break;
            }
            let t = Instant::now();
            if let Err(e) = placement.fence(&l.scope, l.epoch) {
                tracing::warn!(
                    class = %l.scope.class_key,
                    %e,
                    "do lease release (fence) failed; lease lapses by TTL"
                );
            }
            crate::metrics::registry().observe(
                "of_host_do_placement_op_seconds",
                &[("tenant", tenant), ("op", "release")],
                t.elapsed().as_secs_f64(),
            );
        }
    }

    /// P3c-2: renew every held lease due within `renew_margin_ms`;
    /// a renewal still failing inside `kill_margin_ms` of expiry
    /// forces the writer down BEFORE the lease lapses — never run a
    /// DO writer without a verified lease. Every lease outcome arms
    /// `do_lease_wake` at that lease's next decision boundary
    /// (renew_due / kill_due) so the kill guarantee does NOT depend on
    /// `monitor_interval` being smaller than the margin.
    pub(in crate::supervisor) fn service_do_leases(&mut self, now: Instant) {
        let now_ms = wall_now_ms();
        let renew_margin = self.deps.placement.renew_margin_ms();
        let kill_margin = self.deps.placement.kill_margin_ms();
        let mut wake_at: Option<Instant> = None;
        let mut min_remaining_ms = u64::MAX;
        let mut lost_active = false;
        let mut lost_draining: Vec<usize> = Vec::new();
        // Stage 4a: withhold the ACTIVE generation's renewals while the
        // host cannot prove it is serving (workerd silent past the
        // bound, or this loop itself ran late). The withheld renew is
        // reported as a transient failure into the existing path below.
        let actor_late = match (self.do_liveness, self.do_lease_wake) {
            (Some(m), Some(w)) => now.saturating_duration_since(w) > m,
            _ => false,
        };
        let withhold_active = actor_late || self.do_workerd_stalled(now);
        let withhold_signal = if actor_late { "actor" } else { "workerd" };
        // Renew active + draining (draining gens still write until exit).
        let mut renew_set = |leases: &mut Vec<DoLeaseEntry>,
                             is_active: bool,
                             withhold: bool,
                             gen_idx: usize,
                             tenant: &str,
                             placement: &dyn crate::do_placement::DoPlacement,
                             lost_draining: &mut Vec<usize>| {
            for l in leases.iter_mut() {
                if l.expires_at_ms >= u64::MAX / 4 {
                    continue; // non-expiring (LocalPlacement)
                }
                let renew_due = l.expires_at_ms.saturating_sub(renew_margin);
                let kill_due = l.expires_at_ms.saturating_sub(kill_margin);
                min_remaining_ms = min_remaining_ms.min(l.expires_at_ms.saturating_sub(now_ms));
                let mut wake_in = |ms: u64| {
                    let cand = now + Duration::from_millis(ms.min(60_000));
                    wake_at = Some(wake_at.map_or(cand, |w: Instant| w.min(cand)));
                };
                if now_ms < renew_due {
                    wake_in(renew_due - now_ms);
                    continue;
                }
                let t_renew = Instant::now();
                let renew_res = if withhold {
                    // Count/log only renewals actually withheld (inside
                    // the renew window), not every stalled tick.
                    crate::metrics::registry().inc(
                        "of_host_do_liveness_withheld_total",
                        &[("tenant", tenant), ("signal", withhold_signal)],
                        1.0,
                    );
                    tracing::warn!(
                        tenant = %tenant,
                        signal = withhold_signal,
                        "do liveness stall: withholding placement lease renewal"
                    );
                    Err(crate::do_placement::PlacementError::Store(
                        std::io::Error::other("do-liveness-stalled"),
                    ))
                } else {
                    placement.renew(&l.scope, l.epoch)
                };
                crate::metrics::registry().observe(
                    "of_host_do_placement_op_seconds",
                    &[("tenant", tenant), ("op", "renew")],
                    t_renew.elapsed().as_secs_f64(),
                );
                match renew_res {
                    Ok(new_expiry) => {
                        l.expires_at_ms = new_expiry;
                        crate::metrics::registry().inc(
                            "of_host_do_lease_renewed_total",
                            &[("tenant", tenant)],
                            1.0,
                        );
                        // Re-arm at the next renewal boundary — the
                        // deadline never rides on monitor cadence.
                        wake_in(
                            new_expiry
                                .saturating_sub(renew_margin)
                                .saturating_sub(now_ms),
                        );
                    }
                    Err(
                        e @ (crate::do_placement::PlacementError::Fenced { .. }
                        | crate::do_placement::PlacementError::Precondition(_)),
                    ) => {
                        // P3c-2-r1: Fenced is a TERMINAL verdict — the
                        // epoch/holder provably moved on, nothing to
                        // retry. Every fenced writer dies NOW (not at
                        // kill_due): a migration fence must bound the
                        // stop-write window by the notify/renew cadence,
                        // never by expiry-minus-margin.
                        tracing::error!(
                            tenant = %tenant,
                            class = %l.scope.class_key,
                            %e,
                            "do lease fenced; stopping writer immediately"
                        );
                        if is_active {
                            lost_active = true;
                        } else {
                            lost_draining.push(gen_idx);
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            tenant = %tenant,
                            class = %l.scope.class_key,
                            %e,
                            "do lease renew failed"
                        );
                        if now_ms >= kill_due {
                            if is_active {
                                lost_active = true;
                            } else {
                                // A DRAINING writer is still a writer —
                                // past the kill margin it goes down too
                                // (unavailable over dual-write).
                                lost_draining.push(gen_idx);
                            }
                        } else {
                            // Deterministic re-check at the kill
                            // boundary; the ≤60s cap keeps a bounded
                            // retry cadence in between.
                            wake_in(kill_due - now_ms);
                        }
                    }
                }
            }
        };
        if let Some(g) = &mut self.active {
            renew_set(
                &mut g.leases,
                true,
                withhold_active,
                usize::MAX,
                &self.tenant_id,
                &*self.deps.placement,
                &mut lost_draining,
            );
        }
        for (i, g) in self.draining.iter_mut().enumerate() {
            renew_set(
                &mut g.leases,
                false,
                false,
                i,
                &self.tenant_id,
                &*self.deps.placement,
                &mut lost_draining,
            );
        }
        // DO1-r2 P0-2a: HELD departing leases — dead writers awaiting
        // their `Final` commit. Renewed like normal leases (a lapse
        // would let the target fence into a stale restore); a Fenced/
        // Precondition verdict means the epoch provably moved on —
        // the entry drops, the pending retry takes the fenced-commit
        // path instead. No kill-margin: there is no writer to stop.
        let mut i = 0;
        while i < self.held_departing.len() {
            let l = &mut self.held_departing[i];
            if l.expires_at_ms >= u64::MAX / 4
                || now_ms < l.expires_at_ms.saturating_sub(renew_margin)
            {
                i += 1;
                continue;
            }
            let t_renew = Instant::now();
            let renew_res = self.deps.placement.renew(&l.scope, l.epoch);
            crate::metrics::registry().observe(
                "of_host_do_placement_op_seconds",
                &[("tenant", &self.tenant_id), ("op", "renew")],
                t_renew.elapsed().as_secs_f64(),
            );
            match renew_res {
                Ok(new_expiry) => {
                    l.expires_at_ms = new_expiry;
                    crate::metrics::registry().inc(
                        "of_host_do_lease_renewed_total",
                        &[("tenant", &self.tenant_id), ("kind", "held-departing")],
                        1.0,
                    );
                    i += 1;
                }
                Err(
                    e @ (crate::do_placement::PlacementError::Fenced { .. }
                    | crate::do_placement::PlacementError::Precondition(_)),
                ) => {
                    tracing::error!(
                        tenant = %self.tenant_id,
                        class = %l.scope.class_key,
                        %e,
                        "held departing lease fenced; dropping hold (pending retry takes fenced-commit path)"
                    );
                    self.held_departing.remove(i);
                }
                Err(e) => {
                    tracing::warn!(
                        tenant = %self.tenant_id,
                        class = %l.scope.class_key,
                        %e,
                        "held departing lease renew failed"
                    );
                    i += 1;
                }
            }
        }
        // MIG-17: carried switch leases — same shape as
        // held_departing (dead writer, no kill-margin) but ANY
        // renewal failure voids the carry: the pending launch must
        // never open the class on an unverifiable lease (fail
        // closed). The entry drops into `carried_lost`, is fenced
        // best-effort, and the launch's pipeline consume takes the
        // classic acquire-failure path (release partial set, retry
        // +5 s); the retry's normal acquire then decides cleanly.
        let mut i = 0;
        while i < self.carried_leases.len() {
            let l = &mut self.carried_leases[i];
            if l.expires_at_ms >= u64::MAX / 4
                || now_ms < l.expires_at_ms.saturating_sub(renew_margin)
            {
                i += 1;
                continue;
            }
            let t_renew = Instant::now();
            let renew_res = self.deps.placement.renew(&l.scope, l.epoch);
            crate::metrics::registry().observe(
                "of_host_do_placement_op_seconds",
                &[("tenant", &self.tenant_id), ("op", "renew")],
                t_renew.elapsed().as_secs_f64(),
            );
            match renew_res {
                Ok(new_expiry) => {
                    l.expires_at_ms = new_expiry;
                    crate::metrics::registry().inc(
                        "of_host_do_lease_renewed_total",
                        &[("tenant", &self.tenant_id), ("kind", "carried")],
                        1.0,
                    );
                    i += 1;
                }
                Err(e) => {
                    let terminal = matches!(
                        e,
                        crate::do_placement::PlacementError::Fenced { .. }
                            | crate::do_placement::PlacementError::Precondition(_)
                    );
                    if terminal {
                        tracing::error!(
                            tenant = %self.tenant_id,
                            class = %l.scope.class_key,
                            %e,
                            "carried do lease fenced; voiding carry (launch fails closed)"
                        );
                    } else {
                        tracing::warn!(
                            tenant = %self.tenant_id,
                            class = %l.scope.class_key,
                            %e,
                            "carried do lease renew failed; voiding carry (launch fails closed)"
                        );
                    }
                    let l = self.carried_leases.remove(i);
                    self.carried_lost
                        .insert((l.scope.worker.clone(), l.scope.class_key.clone()));
                    crate::metrics::registry().inc(
                        "of_host_do_lease_lost_total",
                        &[("tenant", &self.tenant_id), ("gen", "carried")],
                        1.0,
                    );
                    Self::release_leases(&*self.deps.placement, &self.tenant_id, &[l]);
                }
            }
        }
        // Issue #1356: leases acquired before spawn (a prepared launch
        // waiting for a launch permit) are renewed like carried ones;
        // losing one before the spawn fails the attempt closed.
        let mut pending_lost = false;
        let mut i = 0;
        while i < self.pending_do_leases.len() {
            let l = &mut self.pending_do_leases[i];
            if l.expires_at_ms >= u64::MAX / 4 {
                i += 1;
                continue;
            }
            let renew_due = l.expires_at_ms.saturating_sub(renew_margin);
            let kill_due = l.expires_at_ms.saturating_sub(kill_margin);
            min_remaining_ms = min_remaining_ms.min(l.expires_at_ms.saturating_sub(now_ms));
            let mut wake_in = |ms: u64| {
                let cand = now + Duration::from_millis(ms.min(60_000));
                wake_at = Some(wake_at.map_or(cand, |w: Instant| w.min(cand)));
            };
            if now_ms < renew_due {
                wake_in(renew_due - now_ms);
                i += 1;
                continue;
            }
            let t_renew = Instant::now();
            let renew_res = self.deps.placement.renew(&l.scope, l.epoch);
            crate::metrics::registry().observe(
                "of_host_do_placement_op_seconds",
                &[("tenant", &self.tenant_id), ("op", "renew")],
                t_renew.elapsed().as_secs_f64(),
            );
            match renew_res {
                Ok(new_expiry) => {
                    l.expires_at_ms = new_expiry;
                    crate::metrics::registry().inc(
                        "of_host_do_lease_renewed_total",
                        &[("tenant", &self.tenant_id), ("kind", "pending")],
                        1.0,
                    );
                    wake_in(
                        new_expiry
                            .saturating_sub(renew_margin)
                            .saturating_sub(now_ms),
                    );
                    i += 1;
                }
                Err(e) => {
                    let terminal = matches!(
                        e,
                        crate::do_placement::PlacementError::Fenced { .. }
                            | crate::do_placement::PlacementError::Precondition(_)
                    );
                    if terminal || now_ms >= kill_due {
                        tracing::error!(
                            tenant = %self.tenant_id,
                            class = %l.scope.class_key,
                            %e,
                            "pending do lease lost before launch; aborting attempt (fail closed)"
                        );
                        pending_lost = true;
                        break;
                    }
                    tracing::warn!(
                        tenant = %self.tenant_id,
                        class = %l.scope.class_key,
                        %e,
                        "pending do lease renew failed"
                    );
                    wake_in(kill_due - now_ms);
                    i += 1;
                }
            }
        }
        if pending_lost {
            crate::metrics::registry().inc(
                "of_host_do_lease_lost_total",
                &[("tenant", &self.tenant_id), ("gen", "pending")],
                1.0,
            );
            self.runtime
                .set_last_error(Some("do-placement-unavailable".into()));
            self.abort_pending();
            self.set_retry_at(Some(Instant::now() + Duration::from_secs(5)));
        }
        if let Some(at) = self.renew_probed(now, now_ms, renew_margin) {
            wake_at = Some(wake_at.map_or(at, |w| w.min(at)));
        }
        if min_remaining_ms != u64::MAX {
            crate::metrics::registry().set(
                "of_host_do_lease_remaining_seconds",
                &[("tenant", &self.tenant_id)],
                min_remaining_ms as f64 / 1000.0,
            );
        }
        self.do_lease_wake = wake_at;
        if lost_active {
            crate::metrics::registry().inc(
                "of_host_do_lease_lost_total",
                &[("tenant", &self.tenant_id)],
                1.0,
            );
            self.lease_lost_kill_active();
        }
        for idx in lost_draining.into_iter().rev() {
            crate::metrics::registry().inc(
                "of_host_do_lease_lost_total",
                &[("tenant", &self.tenant_id), ("gen", "draining")],
                1.0,
            );
            self.lease_lost_kill_draining(idx);
        }
    }

    /// P3c-2: a draining generation whose lease renewal is still
    /// failing at `kill_due` is force-killed — same kill-on-drop
    /// guard as the active path; its slots are already closed, so the
    /// only loss is in-flight requests (chosen over unfenced writes).
    pub(super) fn lease_lost_kill_draining(&mut self, idx: usize) {
        if idx >= self.draining.len() {
            return;
        }
        let g = self.draining.remove(idx);
        tracing::error!(
            tenant = %self.tenant_id,
            pid = g.pid,
            "do lease lost inside kill margin; killing draining writer before expiry"
        );
        // Same rationale as `lease_lost_kill_active`: the failure was
        // observational — no fence; the TTL already bounds the lease.
        g.watcher.abort();
    }

    /// P3c-2: lease lost — stop the writer NOW (bounded by the kill
    /// margin remaining before expiry). Routing is cleared so the
    /// class stops accepting requests immediately; the retry path
    /// re-acquires (epoch+1) when the store recovers. We do NOT fence:
    /// the renew failure was observational — we may still be the
    /// legitimate holder, and fencing now would only race the expiry
    /// that already bounds the old writer's lifetime.
    pub(in crate::supervisor) fn lease_lost_kill_active(&mut self) {
        tracing::error!(
            tenant = %self.tenant_id,
            "do lease lost inside kill margin; stopping writer before expiry"
        );
        if let Some(gen) = self.active.take() {
            self.cancel_pre_deploy();
            // Aborting the exit watcher drops the GroupChild — its
            // kill-on-drop guard SIGKILLs the process group.
            gen.watcher.abort();
            // MIG-11-r2: `serving` drops BEFORE the maps empty — the
            // fenced-kill overlap must resolve `NoServing`, never a
            // false "not declared" 404.
            self.runtime.set_serving(false);
            self.runtime.routing.store(Arc::new(BTreeMap::new()));
            self.runtime
                .qconsumer_routing
                .store(Arc::new(BTreeMap::new()));
            self.runtime.wfops_routing.store(Arc::new(BTreeMap::new()));
            self.runtime
                .wfop_token_routing
                .store(Arc::new(BTreeMap::new()));
            self.runtime.cron_routing.store(Arc::new(BTreeMap::new()));
            self.runtime.set_active_pid(0);
            self.runtime.stats.crashes.fetch_add(1, Ordering::Relaxed);
            self.transit(Transition::Crash);
            self.set_retry_at(Some(Instant::now() + Duration::from_secs(5)));
        }
    }

    /// MIG-17: is this class still desired under the SAME worker in
    /// the pending spec — the carry condition (same host, same
    /// worker, same class_key).
    pub(super) fn desired_still_wants(&self, scope: &crate::do_placement::PlacementScope) -> bool {
        self.desired_spec
            .as_ref()
            .and_then(|s| s.do_storage.as_ref())
            .and_then(|d| d.worker_classes.get(&scope.worker))
            .is_some_and(|keys| keys.iter().any(|k| k == &scope.class_key))
    }

    /// #432: stand a stale departing-Final retry (entry, on-disk
    /// `.final-snap-pending` marker, and held lease copy) down when
    /// the class is STILL desired under the same worker — a Stop
    /// episode that treated every class as departing left it behind,
    /// and a restart re-seeds it. Uploading `Final` from the live
    /// class dir would fence that writer's later WAL adoption, and
    /// releasing the held lease would fence the live generation, so
    /// the held copy is dropped WITHOUT fencing. Returns true when a
    /// retry was stood down.
    /// The in-flight departing upload's `(worker, class_key)` when
    /// `do_spec` would open or move that class dir — the class is
    /// declared under the same worker again, or a transfer names that
    /// worker as its source (the handoff renames the source dir). A
    /// launch must wait for the flight to settle.
    pub(in crate::supervisor) fn departing_flight_blocks_launch(
        &self,
        do_spec: &crate::spec::DoStorageSpec,
    ) -> Option<(String, String)> {
        let f = self.departing_snap_in_flight.as_ref()?;
        let (worker, class_key) = &f.pair;
        let redeclared = do_spec
            .worker_classes
            .get(worker)
            .is_some_and(|keys| keys.iter().any(|k| k == class_key));
        let transfer_source = do_spec
            .transfer_sources
            .iter()
            .any(|((_, key), src)| key == class_key && src == worker);
        (redeclared || transfer_source).then(|| f.pair.clone())
    }

    pub(in crate::supervisor) fn stand_down_still_desired(
        &mut self,
        scope: &crate::do_placement::PlacementScope,
    ) -> bool {
        if !self.desired_still_wants(scope) && !self.do_class_same_worker_live(scope) {
            return false;
        }
        let pair = (scope.worker.clone(), scope.class_key.clone());
        // The upload for this class is running off-actor: leave the
        // entry, marker and held lease for its fold to settle (the
        // launch gate keeps the new generation off the dir until
        // then). Callers treat `true` as "skip this entry".
        if self
            .departing_snap_in_flight
            .as_ref()
            .is_some_and(|f| f.pair == pair)
        {
            return true;
        }
        self.departing_snap_pending.remove(&pair);
        clear_final_pending(scope);
        self.held_departing
            .retain(|l| !(l.scope.worker == pair.0 && l.scope.class_key == pair.1));
        crate::metrics::registry().inc(
            "of_host_do_snapshots_total",
            &[("tenant", &self.tenant_id), ("outcome", "final-superseded")],
            1.0,
        );
        tracing::info!(
            tenant = %self.tenant_id,
            worker = %scope.worker,
            class = %scope.class_key,
            "do departing-class final snapshot stood down — class still desired under this worker"
        );
        true
    }
}
