//! The post-preflight launch pipeline: DO placement, switch wait, and generation spawn.

use super::*;

impl Actor {
    pub(in crate::supervisor) fn launch_after_predeploy(
        &mut self,
        mut desired: Box<TenantLaunchSpec>,
        full_desired: &TenantLaunchSpec,
    ) {
        // #409: same gate as `start_pending_launch` — a preflight
        // verdict that lands while an aborted child is still dying
        // must not reach the placement pipeline (it would acquire
        // and open the class dirs under the dying writer). The
        // reap service re-drives from the desired spec.
        if !self.dying_pending.is_empty() {
            self.launch_deferred = true;
            return;
        }
        if !self.excluded.is_empty() || !self.degraded_do.is_empty() {
            // The reduced generation serves the SAME desired — stamp
            // the full fingerprint so `expected == serving` holds for
            // the workers it does run (the excluded ones report
            // `config-load` via `excluded_workers`).
            desired.config_digest = full_desired.config_digest.clone();
            crate::metrics::registry().inc(
                "of_host_generation_excluded_workers",
                &[("tenant", &self.tenant_id)],
                self.excluded.len() as f64,
            );
        }
        // C1: bind this tenant's Cache API unix listener ONCE per
        // actor — data and socket survive generation switches (CF
        // per-zone semantics scoped to the tenant). A bind failure
        // DEGRADES instead of blocking the launch: the emitted
        // `cacheApiOutbound` then points at a missing socket and
        // workerd's `caches.*` ops throw explicitly (verified
        // upstream: connect failure → typed exception, never a fake
        // hit/store). Observable via metric + last_error.
        if self.cache_listener.is_none() {
            if let Some(svc) = &self.deps.cache {
                match svc.serve_tenant(&self.tenant_id, desired.isolation.map(|i| (i.uid, i.gid))) {
                    Ok(l) => self.cache_listener = Some(l),
                    Err(e) => {
                        crate::metrics::registry().inc(
                            "of_host_cache_listener_errors_total",
                            &[("tenant", self.tenant_id.as_str()), ("stage", "bind")],
                            1.0,
                        );
                        tracing::error!(
                            tenant = %self.tenant_id,
                            %e,
                            "cache listener bind failed; launching degraded (caches.* fails explicitly)"
                        );
                        self.runtime
                            .set_last_error(Some(format!("cache-bind: {e}")));
                    }
                }
            }
        }
        // AE: bind this tenant's ingest socket once per actor — ONLY
        // when this generation actually emits dataset externals at it
        // (the rendered `external_addrs` is the single source of
        // truth). A bind failure DEGRADES like the cache path: the
        // emitted designator then points at a missing socket and
        // `writeDataPoint()` fails inside workerd instead of faking
        // ingest. Observable via metric + last_error.
        if self.ae_listener.is_none() {
            if let Some(svc) = &self.deps.ae {
                let needs = svc
                    .tenant_addr(&self.tenant_id)
                    .ok()
                    .map(|addr| desired.external_addrs.iter().any(|e| e.address == addr))
                    .unwrap_or(false);
                if needs {
                    match svc
                        .serve_tenant(&self.tenant_id, desired.isolation.map(|i| (i.uid, i.gid)))
                    {
                        Ok(l) => self.ae_listener = Some(l),
                        Err(e) => {
                            crate::metrics::registry().inc(
                                "of_host_ae_listener_errors_total",
                                &[("tenant", self.tenant_id.as_str()), ("stage", "bind")],
                                1.0,
                            );
                            tracing::error!(
                                tenant = %self.tenant_id,
                                %e,
                                "ae listener bind failed; launching degraded (writeDataPoint fails explicitly)"
                            );
                            self.runtime.set_last_error(Some(format!("ae-bind: {e}")));
                        }
                    }
                }
            }
        }
        // Set when DO classes are left out of this launch: the
        // generation rebuilt without them.
        let mut degraded_spec: Option<Box<TenantLaunchSpec>> = None;
        // #1355: local databases kept on quick_check alone that this
        // launch should re-check in the background after install.
        let mut integrity_rechecks: Vec<(crate::do_placement::PlacementScope, Vec<String>)> =
            Vec::new();
        {
            let new_has_do = desired.do_storage.is_some();
            let old_has_do = self
                .active
                .as_ref()
                .is_some_and(|g| g.spec.do_storage.is_some())
                || self.draining.iter().any(|g| g.had_do_storage);
            if new_has_do || old_has_do {
                // #1351: a background degrade probe holds the
                // per-scope pipeline locks for its whole restore.
                // Draining the old generation first and then running
                // the switch would fail the whole launch with
                // `ScopeBusy` until the probe finished — the tenant
                // (already degraded) would stay down for minutes.
                // Ask the probe to stop, keep the old generation
                // serving, and re-drive this launch when the probe's
                // result lands and its locks are released.
                if self.degrade_probe.in_flight.is_some() {
                    self.cancel_degrade_probe();
                    self.degrade_probe_deferred_launch = true;
                    tracing::info!(
                        tenant = %self.tenant_id,
                        "do switch deferred: background degrade probe still holds scope locks"
                    );
                    return;
                }
                // Serialized: a live generation must be fully dead
                // before the new one opens the shared class dirs —
                // even when only ONE side carries DO (a non-DO old gen
                // never writes the dirs, but the delete-sweep needs the
                // same "nothing old alive" precondition; one ordering
                // rule, bounded gap, observable).
                //
                // MIG-13: prewarm the incoming generation while the
                // old one still serves — spawn, capnp load, socket
                // bind, readiness and module compile all complete
                // before the request hold begins; only the config
                // swap that opens real DO storage stays serialized.
                if self.prewarm.is_none() && !self.prewarm_burned && self.active.is_some() {
                    match self.start_prewarm_fresh(&desired, full_desired) {
                        Ok(()) => return,
                        Err(why) => {
                            // Prewarm is an optimization — degrade to
                            // the classic serialized launch, never a
                            // correctness dependency.
                            crate::metrics::registry().inc(
                                "of_host_prewarm_total",
                                &[("tenant", &self.tenant_id), ("outcome", "skipped")],
                                1.0,
                            );
                            tracing::info!(
                                tenant = %self.tenant_id,
                                %why,
                                "do switch: prewarm unavailable; classic serialized launch"
                            );
                        }
                    }
                }
                // A warm generation must exist before the gate opens —
                // otherwise the hold would re-expose the full cold
                // start this design removes.
                if self.prewarm.as_ref().is_some_and(|p| p.warm.is_none()) {
                    return;
                }
                if let Some(old) = self.active.take() {
                    // MIG-11: gate FIRST — a route-map miss between
                    // the clear and `begin()` would otherwise reach a
                    // caller as a genuine-absence 404. With the gate
                    // already active, every entry point sees either a
                    // live slot or a held window, never a false 404.
                    // Holding disabled (`switchHoldMs = 0`) also
                    // disables the separate hard ceiling.
                    let hold_enabled = self.switch_hold_budget.is_some_and(|b| !b.is_zero());
                    let hard = if hold_enabled {
                        self.switch_hold_hard_budget
                    } else {
                        None
                    };
                    self.runtime.switch_gate.begin_switch(hard);
                    self.enter_draining(old, Instant::now(), true);
                    // MIG-11-r2: `serving` drops BEFORE the maps
                    // empty — inside the gate every waiter holds, but
                    // a resolve started between `begin` and here must
                    // never read "serving + empty map".
                    self.runtime.set_serving(false);
                    // MIG-13: workers that cannot reach DO storage
                    // through the binding graph already serve from the
                    // warm generation — they never hold through the
                    // drain window. DO-reachable workers stay off-map
                    // and hold through the swap.
                    let empty = EarlyFlip::default();
                    let early = self
                        .prewarm
                        .as_ref()
                        .and_then(|p| p.warm.as_ref())
                        .map(|w| &w.early)
                        .unwrap_or(&empty);
                    self.runtime.routing.store(early.routing.clone());
                    self.runtime
                        .qconsumer_routing
                        .store(early.qconsumer.clone());
                    self.runtime.wfops_routing.store(early.wfops.clone());
                    self.runtime
                        .wfop_token_routing
                        .store(Arc::new(early.wfop_tokens.clone()));
                    self.runtime.cron_routing.store(early.cron.clone());
                    self.runtime.set_active_pid(0);
                    tracing::info!(
                        tenant = %self.tenant_id,
                        "do serialized switch: old generation draining before new launch"
                    );
                }
                if !self.draining.is_empty() {
                    if self.do_wait_since.is_none() {
                        self.do_wait_since = Some(Instant::now());
                        crate::metrics::registry().inc("of_host_do_switch_waits_total", &[], 1.0);
                        tracing::info!(
                            tenant = %self.tenant_id,
                            "do serialized switch: waiting for old generation to exit"
                        );
                    }
                    return;
                }
            }
            // P3c-2: placement lease `acquire` for every class the
            // new generation will open, BEFORE launch. Authoritative
            // impls (object-store CAS) fail CLOSED — no lease, no
            // workerd (a held lease elsewhere means another cell owns
            // the class; launching would dual-write). Advisory impls
            // (LocalPlacement, standalone) keep the P3c-1 warn-and-
            // continue behavior: the serialized gate above is their
            // mutual exclusion.
            //
            // MIG-17: the per-class `acquire → record → handoff →
            // restore → claim → seq-label` chain runs through
            // `do_switch_pipeline::run` at bounded concurrency — N
            // classes cost ~ceil(N/K) serial store round trips
            // instead of N×~8 inside the switch hold. Classes the
            // just-exited generation still held under the SAME worker
            // arrive carried (`on_exited` never released them):
            // `reaffirm` revalidates the same epoch for one read —
            // plus a renew only when already due — instead of a
            // fence + re-acquire CAS pair. Semantics are unchanged:
            // any failure releases the partial set, `retry_at` +5 s,
            // never a partial launch; phase 2 (writer claims) runs
            // only once every phase-1 result is Ok (WAL1), and
            // `wal.start` still follows all claims.
            // MIG-17: a spec with no do_storage can never consume the
            // serialized-switch carry — the whole set takes the
            // normal departing path now (same handling the do_spec
            // block gives leftover entries below).
            if desired.do_storage.is_none() {
                self.drain_carried();
                self.release_probed();
            }
            if let Some(do_spec) = &desired.do_storage {
                // Issue #1356: DO placement/restore can take
                // arbitrarily long (a large local scan or snapshot
                // pull). Do not hold the host-wide launch permit
                // through it: other tenants' launches would queue
                // behind this restore. The permit is re-acquired
                // before the process spawn below; if the cap is busy
                // the attempt parks as `prepared_launch`.
                self.release_launch_permit();
                // A departing `Final` upload for a class this
                // generation re-declares is still reading its class
                // dir off-actor. Launching now would let the new
                // writer mutate the dir mid-upload and the upload
                // commit a `Final` of a live dir (which then refuses
                // the writer's WAL on restore). Hold the launch until
                // the flight's fold settles it.
                if let Some(pair) = self.departing_flight_blocks_launch(do_spec) {
                    tracing::info!(
                        tenant = %self.tenant_id,
                        worker = %pair.0,
                        class = %pair.1,
                        "do launch deferred: departing final snapshot still uploading from this class dir"
                    );
                    self.set_retry_at(Some(Instant::now() + Duration::from_secs(1)));
                    return;
                }
                // Consume the serialized-switch carry — a leftover
                // here means the desired moved on mid-switch (or the
                // attempt is an exclusion-reduced re-assembly), so
                // the lease takes the normal departing path now.
                let mut carried_map: std::collections::BTreeMap<(String, String), DoLeaseEntry> =
                    std::mem::take(&mut self.carried_leases)
                        .into_iter()
                        .map(|l| ((l.scope.worker.clone(), l.scope.class_key.clone()), l))
                        .collect();
                let carried_lost = std::mem::take(&mut self.carried_lost);
                let carried_clean = std::mem::take(&mut self.carried_clean);
                // Leases a passing probe holds for classes rejoining
                // this launch: reaffirmed, and the restored dir kept
                // without a rescan when nothing moved since.
                let mut probed_map: std::collections::BTreeMap<
                    (String, String),
                    (DoLeaseEntry, crate::do_switch_pipeline::ProbeProof),
                > = std::mem::take(&mut self.probed)
                    .into_iter()
                    .map(|p| ((p.0.scope.worker.clone(), p.0.scope.class_key.clone()), p))
                    .collect();
                let mut probed_integrity = std::mem::take(&mut self.probed_integrity);
                let mut probed_rechecks: Vec<(usize, Vec<String>)> = Vec::new();
                let mut forced_release: Vec<DoLeaseEntry> = Vec::new();
                let mut inputs: Vec<crate::do_switch_pipeline::PipeIn> = Vec::new();
                let user_classes = self.degradable_do_classes(&desired);
                let mut degradable: Vec<bool> = Vec::new();
                for (worker_id, keys) in &do_spec.worker_classes {
                    for class_key in keys {
                        // Left out of this generation: no lease, no
                        // restore; its binding is a stand-in.
                        if self.degraded_do.contains(class_key) {
                            continue;
                        }
                        let scope = crate::do_placement::PlacementScope {
                            tenant: self.tenant_id.clone(),
                            worker: worker_id.clone(),
                            class_key: class_key.clone(),
                            class_dir: do_spec.tenant_dir.join(worker_id).join(class_key),
                        };
                        let pair = (worker_id.clone(), class_key.clone());
                        let transfer_src = do_spec.transfer_sources.get(&pair).cloned();
                        // MIG-17: a TRANSFERRED class is never
                        // carried — the lease must cycle (fence +
                        // re-acquire + handoff) exactly like the
                        // serial path so the Final-baseline gate
                        // still orders against a fresh epoch. A
                        // carried entry here (desired re-declared
                        // `from_worker_id` on the same worker mid-
                        // switch) is released now — the pipeline's
                        // plain acquire mints a fresh epoch.
                        let carry = match (transfer_src.is_some(), carried_map.remove(&pair)) {
                            (false, Some(l)) if carried_clean.contains(&pair) => {
                                crate::do_switch_pipeline::Carry::LeaseClean(l.epoch)
                            }
                            (false, Some(l)) => crate::do_switch_pipeline::Carry::Lease(l.epoch),
                            (true, Some(l)) => {
                                forced_release.push(l);
                                crate::do_switch_pipeline::Carry::None
                            }
                            _ if transfer_src.is_none() && carried_lost.contains(&pair) => {
                                crate::do_switch_pipeline::Carry::Lost
                            }
                            _ => crate::do_switch_pipeline::Carry::None,
                        };
                        // A transferred class cycles its lease like
                        // any other (see above), so its probe lease
                        // goes back.
                        let carry = match (carry, probed_map.remove(&pair)) {
                            (crate::do_switch_pipeline::Carry::None, Some((_, proof)))
                                if transfer_src.is_none() =>
                            {
                                crate::do_switch_pipeline::Carry::Probed(proof)
                            }
                            (carry, Some((l, _))) => {
                                forced_release.push(l);
                                carry
                            }
                            (carry, None) => carry,
                        };
                        if matches!(&carry, crate::do_switch_pipeline::Carry::Probed(_)) {
                            if let Some(dbs) = probed_integrity.remove(&pair) {
                                if !dbs.is_empty() {
                                    probed_rechecks.push((inputs.len(), dbs));
                                }
                            }
                        }
                        degradable.push(user_classes.contains(class_key));
                        inputs.push(crate::do_switch_pipeline::PipeIn {
                            scope,
                            carry,
                            transfer_src,
                        });
                    }
                }
                forced_release.extend(probed_map.into_values().map(|(l, _)| l));
                if !forced_release.is_empty() {
                    Self::release_leases(&*self.deps.placement, &self.tenant_id, &forced_release);
                }
                if !carried_map.is_empty() {
                    self.carried_leases = carried_map.into_values().collect();
                    self.drain_carried();
                }
                let pipe_t0 = Instant::now();
                let pipe_cfg = self.do_pipeline;
                // A user DO class whose placement or restore failed is
                // left out instead of holding the tenant down: the hook
                // rebuilds the generation without it BEFORE any writer
                // claim lands, so a failed rebuild still takes the
                // plain fail-closed path below.
                let mut degraded: Option<(Box<TenantLaunchSpec>, BTreeSet<String>)> = None;
                let outcomes = {
                    let deps = crate::do_switch_pipeline::PipeDeps {
                        tenant: &self.tenant_id,
                        tenant_dir: &do_spec.tenant_dir,
                        placement: &*self.deps.placement,
                        snap: self.deps.do_snap.as_deref().map(|s| {
                            crate::do_switch_pipeline::SnapView {
                                store: &s.store,
                                placement: &s.placement,
                                wal: s.wal.as_deref(),
                            }
                        }),
                        cfg: pipe_cfg,
                        t0: pipe_t0,
                    };
                    let mut accept = |failed: &[usize]| {
                        let mut set = self.degraded_do.clone();
                        set.extend(failed.iter().map(|&i| inputs[i].scope.class_key.clone()));
                        match self.reassemble_without(&desired, &set) {
                            Some(Ok(spec)) => {
                                degraded = Some((spec, set));
                                true
                            }
                            Some(Err(error)) => {
                                tracing::warn!(
                                    tenant = %self.tenant_id,
                                    %error,
                                    "do degraded reassembly failed; refusing to launch (fail closed)"
                                );
                                false
                            }
                            None => false,
                        }
                    };
                    crate::do_switch_pipeline::run_degrading(
                        &deps,
                        &inputs,
                        &degradable,
                        &mut accept,
                    )
                };
                // A claim refused after the rebuild fails the attempt
                // closed after all: the rebuilt dir is never used.
                if let Some((spec, set)) = degraded.take() {
                    let claim_failed = outcomes.iter().any(|o| {
                        o.result
                            .as_ref()
                            .is_err_and(|_| !set.contains(&o.scope.class_key))
                    });
                    if claim_failed {
                        if !self.dir_referenced(&spec.work_dir) {
                            let _ = std::fs::remove_dir_all(&spec.work_dir);
                        }
                    } else {
                        degraded = Some((spec, set));
                    }
                }
                // Fold outcomes back into the serial shape: `leases`
                // is the held set — the partial set on failure — and
                // `first_fail` reproduces the serial pass's verdict
                // (it evaluated every acquire before any handoff,
                // every restore before any claim, so the reported
                // failure is the earliest STAGE, first in spec
                // order).
                let mut leases: Vec<DoLeaseEntry> = Vec::new();
                let mut left_out: Vec<DoLeaseEntry> = Vec::new();
                let mut carried_n = 0usize;
                for o in &outcomes {
                    if let Some(lease) = &o.acquired {
                        let entry = DoLeaseEntry {
                            scope: o.scope.clone(),
                            epoch: lease.epoch,
                            expires_at_ms: lease.expires_at_ms,
                        };
                        if degraded.is_some() && o.result.is_err() {
                            left_out.push(entry);
                        } else {
                            leases.push(entry);
                        }
                        self.do_class_keys.insert(o.scope.class_key.clone());
                    }
                    if o.carried {
                        carried_n += 1;
                    }
                }
                let mut first_fail: Option<(usize, crate::do_switch_pipeline::FailStage)> = None;
                for want in degraded
                    .is_none()
                    .then_some([
                        crate::do_switch_pipeline::FailStage::Acquire,
                        crate::do_switch_pipeline::FailStage::Handoff,
                        crate::do_switch_pipeline::FailStage::Restore,
                        crate::do_switch_pipeline::FailStage::Claim,
                        // #439: a concurrent run holds a scope — every
                        // outcome of the refused run carries this stage.
                        crate::do_switch_pipeline::FailStage::Busy,
                        // H3: sibling-skipped classes sort LAST — a real
                        // failure always exists beside an `Aborted` and
                        // must own `last_error`.
                        crate::do_switch_pipeline::FailStage::Aborted,
                    ])
                    .into_iter()
                    .flatten()
                {
                    if let Some(pos) = outcomes
                        .iter()
                        .position(|o| o.result.as_ref().err().is_some_and(|f| f.stage() == want))
                    {
                        first_fail = Some((pos, want));
                        break;
                    }
                }
                // MIG-17: placement-pipeline wall time inside the
                // switch hold — the serial path had no equivalent
                // stage (it WAS the whole gap).
                if let Some(t) = self.do_switch_exit_at {
                    let elapsed = t.elapsed();
                    crate::metrics::registry().observe(
                        "of_host_do_switch_stage_seconds",
                        &[("tenant", &self.tenant_id), ("stage", "placement")],
                        elapsed.as_secs_f64(),
                    );
                    self.runtime.switch_gate.record_stage("placement", elapsed);
                }
                tracing::info!(
                    tenant = %self.tenant_id,
                    classes = inputs.len(),
                    concurrency = pipe_cfg
                        .concurrency
                        .clamp(1, crate::do_switch_pipeline::MAX_CONCURRENCY)
                        .min(inputs.len().max(1)),
                    carried = carried_n,
                    elapsed_ms = pipe_t0.elapsed().as_millis() as u64,
                    ok = first_fail.is_none(),
                    "do placement pipeline complete"
                );
                if let Some((pos, stage)) = first_fail {
                    let o = &outcomes[pos];
                    let err = o.result.as_ref().err().unwrap();
                    match stage {
                        crate::do_switch_pipeline::FailStage::Acquire => {
                            // Identical to the serial acquire failure —
                            // throttled fenced log, release partial
                            // set, retry +5 s, never a partial launch.
                            let now = Instant::now();
                            if self.fenced_log.0.is_none_or(|t| now >= t) {
                                let remaining_ttl_secs = match err {
                                    crate::do_switch_pipeline::PipeFail::Acquire(
                                        crate::do_placement::PlacementError::Fenced {
                                            until_ms,
                                            ..
                                        },
                                    )
                                    | crate::do_switch_pipeline::PipeFail::Acquire(
                                        crate::do_placement::PlacementError::Reserved { until_ms },
                                    ) if *until_ms > 0 => {
                                        Some(until_ms.saturating_sub(wall_now_ms()) / 1000)
                                    }
                                    _ => None,
                                };
                                tracing::error!(
                                    tenant = %self.tenant_id,
                                    worker = %o.scope.worker,
                                    class = %o.scope.class_key,
                                    remaining_ttl_secs,
                                    err = %err.detail(),
                                    "do placement acquire failed; refusing to launch (fail closed)"
                                );
                                let next = self.fenced_log.1.min(Duration::from_secs(60));
                                self.fenced_log.0 = Some(now + next);
                                self.fenced_log.1 = (next * 2).min(Duration::from_secs(60));
                            }
                            self.runtime
                                .set_last_error(Some("do-placement-unavailable".into()));
                        }
                        crate::do_switch_pipeline::FailStage::Handoff => {
                            self.runtime
                                .set_last_error(Some("do-transfer-handoff".into()));
                        }
                        crate::do_switch_pipeline::FailStage::Restore => {
                            self.runtime
                                .set_last_error(Some("do-restore-failed".into()));
                        }
                        crate::do_switch_pipeline::FailStage::Claim => {
                            self.runtime.set_last_error(Some("do-writer-claim".into()));
                        }
                        // #439: the pipeline run was refused whole
                        // because a concurrent run holds a scope —
                        // it took no leases and touched no class
                        // dir, so the partial-set release below is
                        // empty and the +5 s retry re-runs the whole
                        // switch once the holder finishes. Same
                        // waiting-for-lease label as an acquire
                        // refusal: the next attempt simply retries.
                        crate::do_switch_pipeline::FailStage::Busy => {
                            self.runtime
                                .set_last_error(Some("do-placement-unavailable".into()));
                        }
                        // Unreachable in practice — a real failure
                        // always precedes an Aborted in the want
                        // order — but keep a sane label if it ever
                        // wins alone.
                        crate::do_switch_pipeline::FailStage::Aborted => {
                            self.runtime
                                .set_last_error(Some("do-placement-unavailable".into()));
                        }
                    }
                    // Release the partial set, stay not-launched, retry
                    // via the restart backoff — the OLD generation is
                    // already gone (serialized gate), so the class is
                    // down but NEVER dual-writing.
                    crate::do_switch_pipeline::release_all(
                        &*self.deps.placement,
                        &self.tenant_id,
                        &leases,
                        pipe_cfg.concurrency,
                    );
                    self.set_retry_at(Some(Instant::now() + Duration::from_secs(5)));
                    return;
                }
                if let Some((_, set)) = &degraded {
                    self.leave_out_do_classes(&outcomes, set, &left_out);
                }
                for o in &outcomes {
                    if o.result.is_ok() && !o.unfinished_integrity.is_empty() {
                        integrity_rechecks.push((o.scope.clone(), o.unfinished_integrity.clone()));
                    }
                }
                for (i, dbs) in probed_rechecks {
                    if let Some(o) = outcomes
                        .get(i)
                        .filter(|o| o.result.is_ok() && o.unfinished_integrity.is_empty())
                    {
                        integrity_rechecks.push((o.scope.clone(), dbs));
                    }
                }
                // All leases held — next fenced episode logs fresh.
                self.fenced_log = (None, Duration::from_secs(5));
                // WAL1: start tailing only AFTER claims succeed —
                // segments are epoch-namespaced; a class whose claim
                // failed never produces a stream.
                if let Some(snap) = &self.deps.do_snap {
                    if let Some(wal) = &snap.wal {
                        for o in &outcomes {
                            let (Some(lease), Ok(_)) = (&o.acquired, &o.result) else {
                                continue;
                            };
                            // MIG-17c: reaffirm adopted a NEWER
                            // epoch than the carried one — the
                            // retained tail is still bound to the
                            // carried epoch. `wal.start` replaces it
                            // outright (old-epoch segments are
                            // unadoptable at the new epoch; unparsed
                            // frames fold into the db and land in
                            // the fresh tail's immediate first
                            // baseline — see `PipeOutcome::
                            // stale_tail_epoch`).
                            if let Some(stale) = o.stale_tail_epoch {
                                crate::metrics::registry().inc(
                                    "of_host_do_reaffirm_epoch_drift_total",
                                    &[("tenant", &self.tenant_id)],
                                    1.0,
                                );
                                tracing::warn!(
                                    tenant = %self.tenant_id,
                                    class = %o.scope.class_key,
                                    carried_epoch = stale,
                                    adopted_epoch = lease.epoch.0,
                                    "do reaffirm epoch drift — outgoing tail drains under its own labels"
                                );
                            }
                            let seq_label = o.result.as_ref().map(|r| r.seq_label).unwrap_or(0);
                            wal.start(&o.scope, lease.epoch.0, seq_label);
                        }
                    }
                }
                // W6-r3: workflow-instance delete tombstone reclaim —
                // moved AFTER lease acquire + transfer handoff +
                // snapshot/WAL restore + writer-epoch claim, and still
                // BEFORE spawn:
                //  - lease: only classes this host owns may lose files
                //    (an authoritative acquire failure returned early —
                //    reclaim is never reached for unowned classes);
                //  - restore: a resurrected pre-delete file lands
                //    BEFORE this pass so the `_cf_KV.INSTANCE_METADATA`
                //    gate sees the post-restore truth, not pre-restore
                //    absence;
                //  - wal.start: `retire_db` lands on a registered
                //    ClassTail (class-level mark survives discovery);
                //  - safe point: `active.is_none() && draining.is_empty()`
                //    still holds — the serialized gate above ran in the
                //    same synchronous pass; `retire_db` inside reclaim
                //    drops the WalPin before each unlink.
                // Unleased classes are never unlinked — only their
                // already-gone tombstones drop (#446); a spec without
                // do_storage reclaims nothing.
                if self.active.is_none() && self.draining.is_empty() {
                    let leased: std::collections::BTreeSet<String> =
                        leases.iter().map(|l| l.scope.class_key.clone()).collect();
                    crate::wf_delete::reclaim_tenant(
                        &self.tenant_id,
                        &self.deps.wf_tomb_dir,
                        &self.deps.do_snap.as_ref().and_then(|d| d.wal.clone()),
                        Some(&leased),
                    );
                }
                self.pending_do_leases = leases;
                degraded_spec = degraded.map(|(spec, _)| spec);
            }
        }
        self.finish_launch_after_placement(desired, degraded_spec, integrity_rechecks);
    }

    /// Issue #1356: abandon a parked post-restore attempt. Its DO
    /// leases and carried/probed holds go back the same way as any
    /// other aborted launch; a no-op when nothing is parked or held.
    pub(super) fn clear_prepared_launch(&mut self) {
        let had_prepared = self.prepared_launch.take().is_some();
        let had_pending = !self.pending_do_leases.is_empty();
        if had_pending {
            Self::release_leases(
                &*self.deps.placement,
                &self.tenant_id,
                &self.pending_do_leases,
            );
            self.pending_do_leases.clear();
        }
        if had_prepared || had_pending {
            self.drain_carried();
            self.release_probed();
        }
    }

    /// Issue #1356: second half of `launch_after_predeploy`, after
    /// the DO placement/restore work. Re-acquires the host-wide
    /// launch permit before any process spawn (a warm swap included);
    /// when the cap is busy the attempt parks in `prepared_launch`
    /// and is re-driven when a permit frees.
    pub(super) fn finish_launch_after_placement(
        &mut self,
        desired: Box<TenantLaunchSpec>,
        degraded_spec: Option<Box<TenantLaunchSpec>>,
        mut integrity_rechecks: Vec<(crate::do_placement::PlacementScope, Vec<String>)>,
    ) {
        if !self.admit_launch() {
            self.prepared_launch = Some(PreparedLaunch {
                desired,
                degraded_spec,
                integrity_rechecks,
            });
            return;
        }
        // MIG-13: a warm generation swaps its live config instead of
        // spawning a fresh process — and no retry reassembly either:
        // the warm process IS this attempt (own work dir/sockets).
        // M3-r2: consume BEFORE the retry reassembly — a reassembled
        // spec would allocate a fresh gen-<n> dir the warm process
        // never uses (a leaked dir per retry).
        if degraded_spec.is_some() {
            self.discard_prewarm_for_degraded();
        }
        if let Some(ctx) = self.prewarm.take() {
            // MIG-13-r3: once the episode produces its launch attempt
            // it is spent — a failed swap's retry takes the serialized
            // path end-to-end instead of warming a second process for
            // the same desired.
            self.prewarm_burned = true;
            self.attempted_once = true;
            if let Some(warm) = ctx.warm {
                let work_dir = warm.gen.spec.work_dir.clone();
                let desired_digest = self
                    .desired_spec
                    .as_ref()
                    .map(|s| s.config_digest.clone())
                    .unwrap_or_default();
                self.seq += 1;
                let seq = self.seq;
                let ev_tx = self.ev_tx.clone();
                let ready_timeout = self.ready_timeout;
                let probe_timeout = self.probe_timeout;
                let kill_grace = self.kill_grace;
                let tenant = self.tenant_id.clone();
                let files = ctx.files.clone();
                // A standby process keeps its listeners, so the workers
                // it already serves are not interrupted.
                let reloads = warm.swap_needed && !warm.standby;
                // M2-r2: the pre-reload waitUntil bound — same cap the
                // do-switch drain applies to the OLD generation.
                let wu_grace = self.wait_until_grace.min(self.do_switch_wait_until_grace);
                crate::metrics::registry().observe(
                    "of_host_do_switch_stage_seconds",
                    &[("tenant", &self.tenant_id), ("stage", "warm_idle")],
                    warm.warmed_at.elapsed().as_secs_f64(),
                );
                let early_slots: Vec<Arc<EndpointSlot>> = warm
                    .early
                    .routing
                    .values()
                    .chain(warm.early.qconsumer.values())
                    .chain(warm.early.wfops.values())
                    .chain(warm.early.cron.values())
                    .cloned()
                    .collect();
                if reloads {
                    // MIG-13-r3: close the early slots BEFORE the maps
                    // empty — a resolver that already grabbed a slot
                    // `Arc` can then never acquire after the settle
                    // saw in_flight==0, so `swap_finalize`'s settle is
                    // a real quiesce (the r2 race could land a request
                    // on the reloading process).
                    for slot in &early_slots {
                        slot.close();
                    }
                    // The reload tears live listeners down — every
                    // early-flipped worker joins the hold set until
                    // install re-maps its route.
                    self.runtime.routing.store(Arc::new(BTreeMap::new()));
                    self.runtime
                        .qconsumer_routing
                        .store(Arc::new(BTreeMap::new()));
                    self.runtime.wfops_routing.store(Arc::new(BTreeMap::new()));
                    self.runtime
                        .wfop_token_routing
                        .store(Arc::new(BTreeMap::new()));
                    self.runtime.cron_routing.store(Arc::new(BTreeMap::new()));
                }
                // #409: preset the warm pid so an aborted swap's
                // leases release only after that pid is reaped.
                let child_pid = Arc::new(AtomicU32::new(warm.gen.pid));
                self.runtime.switch_gate.mark_swap_started(Instant::now());
                let task = tokio::spawn(async move {
                    let result = swap_finalize(
                        warm,
                        files,
                        early_slots,
                        ready_timeout,
                        probe_timeout,
                        kill_grace,
                        wu_grace,
                        tenant,
                    )
                    .await;
                    let _ = ev_tx.send(Ev::Launched { seq, result }).await;
                });
                self.pending = Some(PendingLaunch {
                    seq,
                    task,
                    work_dir,
                    desired_digest,
                    leases: std::mem::take(&mut self.pending_do_leases),
                    prewarm_swap: true,
                    cold_workers: ctx.cold_workers,
                    child_pid,
                    integrity_rechecks: std::mem::take(&mut integrity_rechecks),
                });
                return;
            }
            if let Some(t) = ctx.task {
                t.abort();
            }
            // MIG-13-r3: an in-flight prewarm spawn superseded by the
            // drain completing leaves its gen dir spent — retire it
            // before the serialized launch below picks a dir.
            self.retire_prewarm_dir(&ctx.work_dir);
        }
        // T13/H2: REASSEMBLE every RETRY with a fresh generation so
        // the launch gets its own work dir and socket namespace — an
        // exiting predecessor's dir cleanup can then never touch them.
        // The first attempt reuses the converge-assembled spec (already
        // a unique gen dir); reassembling it too would orphan that dir.
        // MIG-13-r3: a burned prewarm makes this a retry regardless of
        // `attempted_once` — the desired's own dir was spent by the
        // warm episode (stale `*.sock`, `prewarm-disks`, the twin/live
        // configs), so the serialized retry MUST assemble into a fresh
        // `gen-<n>` dir; the spent one is retired by the abandon path.
        let retry = self.attempted_once || self.prewarm_burned;
        self.attempted_once = true;
        self.spent_dir = Some(desired.work_dir.clone());
        let fresh = match degraded_spec {
            Some(spec) => Some(Ok(spec)),
            None => retry.then(|| self.reassemble_fresh(&desired)).flatten(),
        };
        let spec = match fresh {
            Some(Ok(s)) => s,
            Some(Err(error)) => {
                tracing::warn!(tenant = %self.tenant_id, %error, "retry reassembly failed");
                self.on_launch_failed(SpawnFailure {
                    reason: "assemble",
                    detail: Some(error.to_string()),
                });
                return;
            }
            None => desired.clone(),
        };
        let work_dir = spec.work_dir.clone();
        let desired_digest = self
            .desired_spec
            .as_ref()
            .map(|s| s.config_digest.clone())
            .unwrap_or_default();
        self.seq += 1;
        let seq = self.seq;
        let ev_tx = self.ev_tx.clone();
        let launcher = self.deps.launcher.clone();
        let probe = (self.deps.probe_factory)();
        let ready_timeout = self.ready_timeout;
        let probe_timeout = self.probe_timeout;
        let kill_grace = self.kill_grace;
        let child_pid = Arc::new(AtomicU32::new(0));
        let task_pid = child_pid.clone();
        let cold_workers = crate::cold_start::workers_without_warm_generation(
            self.active.as_ref().map(|g| &g.spec.worker_endpoints),
            &spec.worker_endpoints,
        );
        let task = tokio::spawn(async move {
            let result = launch_one(
                seq,
                spec,
                launcher,
                probe,
                ready_timeout,
                probe_timeout,
                kill_grace,
                task_pid,
            )
            .await;
            let _ = ev_tx.send(Ev::Launched { seq, result }).await;
        });
        self.pending = Some(PendingLaunch {
            seq,
            task,
            work_dir,
            desired_digest,
            leases: std::mem::take(&mut self.pending_do_leases),
            prewarm_swap: false,
            cold_workers,
            child_pid,
            integrity_rechecks: std::mem::take(&mut integrity_rechecks),
        });
    }
}
