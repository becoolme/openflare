//! Generation launch results: install, launch failure, exit handling, and launch scheduling.

use super::*;

impl Actor {
    pub(super) fn on_launched(&mut self, seq: u64, result: Result<PendingGen, SpawnFailure>) {
        let pending = if self.pending.as_ref().is_some_and(|p| p.seq == seq) {
            self.pending.take()
        } else {
            None
        };
        let launched_for = pending
            .as_ref()
            .map(|p| p.desired_digest.clone())
            .unwrap_or_default();
        if pending.as_ref().is_some_and(|p| p.prewarm_swap) {
            self.runtime.switch_gate.finish_swap_stage(Instant::now());
        }
        match result {
            Ok(mut gen) => {
                let Some(p) = pending else {
                    // Superseded attempt that still completed — kill.
                    self.kill_uninstalled(gen);
                    return;
                };
                // P3c-2/W1-r4: the pre-spawn leases ride the pending
                // launch — hand them to the generation so renew/kill
                // -on-loss and the drain-exit release see them. They
                // used to be dropped here with `p`, leaving every
                // LiveGen leaseless: no renewals → the object record
                // expired at TTL under a still-writing gen (dual-write
                // window), and restarts fenced the full leaseMs.
                gen.leases = p.leases;
                self.install_gen(gen, &launched_for, &p.cold_workers, &p.integrity_rechecks);
                // The episode is over: the next restart may prewarm.
                self.prewarm_burned = false;
            }
            Err(failure) => {
                let Some(p) = pending else {
                    return; // stale failure, ignored
                };
                // The attempt is dead — release its leases now rather
                // than letting the retry's acquire fence on the TTL.
                Self::release_leases(&*self.deps.placement, &self.tenant_id, &p.leases);
                if p.prewarm_swap {
                    // MIG-13-r3: a failed swap IS the prewarm
                    // episode's failure — count it and retire the
                    // spent gen dir (`prewarm_burned` was set when the
                    // warm generation was consumed, so the retry is
                    // already on the serialized path).
                    crate::metrics::registry().inc(
                        "of_host_prewarm_total",
                        &[("tenant", &self.tenant_id), ("outcome", "failed")],
                        1.0,
                    );
                    self.retire_prewarm_dir(&p.work_dir);
                }
                self.on_launch_failed(failure);
            }
        }
    }

    /// #1268: close the serialized-switch gate and emit ONE structured
    /// summary line for the window: total gap, per-stage durations,
    /// and held/rejected request counts. Calling it when no window was
    /// opened is just an idempotent `gate.end()`.
    pub(super) fn end_switch_window(&mut self, outcome: &'static str) {
        self.runtime.switch_gate.end();
        let Some(summary) = self.runtime.switch_gate.take_summary() else {
            return;
        };
        let stage_ms = |stage: &'static str| -> u64 {
            summary
                .stages
                .get(stage)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0)
        };
        tracing::info!(
            tenant = %self.tenant_id,
            outcome,
            total_ms = summary.total.as_millis() as u64,
            drain_ms = stage_ms("drain_to_sigterm"),
            waituntil_ms = stage_ms("waituntil_wait"),
            sigterm_to_exit_ms = stage_ms("sigterm_to_exit"),
            placement_ms = stage_ms("placement"),
            swap_ms = stage_ms("swap"),
            exit_to_ready_ms = stage_ms("exit_to_ready"),
            held_requests = summary.held,
            rejected_timeout = summary.rejected_timeout,
            rejected_capacity = summary.rejected_capacity,
            "serialized DO switch summary"
        );
    }

    pub(in crate::supervisor) fn install_gen(
        &mut self,
        gen: PendingGen,
        launched_for: &str,
        cold_workers: &BTreeSet<String>,
        integrity_rechecks: &[(crate::do_placement::PlacementScope, Vec<String>)],
    ) {
        // Issue #401: the attempt resolved (installed below, or
        // killed as unwanted) — free its launch slot either way.
        self.release_launch_permit();
        // Wanted iff the CURRENT desired still equals the desired this
        // attempt was launched for — a retry's reassembled spec may
        // carry a different stamp than `desired_spec` (T13/H2).
        let wanted = !matches!(self.state, TenantState::Draining | TenantState::Stopped)
            && self
                .desired_spec
                .as_ref()
                .is_some_and(|s| s.config_digest == launched_for);
        if !wanted {
            self.kill_uninstalled(gen);
            return;
        }
        let notify = self.runtime.drain_notify.clone();
        let mk_slots =
            |eps: &BTreeMap<String, WorkerEndpoint>| -> BTreeMap<String, Arc<EndpointSlot>> {
                eps.iter()
                    .map(|(worker, endpoint)| {
                        (
                            worker.clone(),
                            Arc::new(EndpointSlot {
                                endpoint: endpoint.clone(),
                                regular_in_flight: AtomicUsize::new(0),
                                upgraded_in_flight: AtomicUsize::new(0),
                                upgraded_close: Arc::new(UpgradedCloseSignal::new()),
                                closed: AtomicBool::new(false),
                                drain_notify: notify.clone(),
                            }),
                        )
                    })
                    .collect()
            };
        let qconsumer_slots = Arc::new(mk_slots(&gen.qconsumer_endpoints));
        let wfops_slots = Arc::new(mk_slots(&gen.wfops_endpoints));
        let cron_slots = Arc::new(mk_slots(&gen.cron_endpoints));
        let slots: BTreeMap<String, Arc<EndpointSlot>> = mk_slots(&gen.endpoints);
        let slots = Arc::new(slots);
        let watcher = spawn_exit_watcher(self.seq, gen.child, self.ev_tx.clone());
        let work_dir = gen.spec.work_dir.clone();
        let live = LiveGen {
            id: self.seq,
            pid: gen.pid,
            spec: gen.spec,
            slots,
            qconsumer_slots,
            wfops_slots,
            cron_slots,
            watcher,
            _control: gen.control,
            work_dir,
            leases: gen.leases,
            do_usage: gen.do_usage,
        };
        let had_old = self.active.is_some();
        // #433: publish the new routes BEFORE the old generation's slots
        // close. The pre-fix order drained first, leaving a window where
        // ingest resolved the still-published old map to a closed slot
        // (`Hit(closed)`) and answered 503 after two attempts.
        let old = self.active.take();
        // Atomic route swap AFTER the new generation proved ready — no
        // gap where requests hit a dead process.
        self.runtime.routing.store(live.slots.clone());
        self.runtime
            .qconsumer_routing
            .store(live.qconsumer_slots.clone());
        self.runtime.wfops_routing.store(live.wfops_slots.clone());
        self.runtime
            .wfop_token_routing
            .store(std::sync::Arc::new(live.spec.wfop_tokens.clone()));
        self.runtime.cron_routing.store(live.cron_slots.clone());
        if self.seg_dir.is_none() {
            self.seg_dir = live.work_dir.parent().map(|p| p.to_path_buf());
        }
        // MIG-11-r2: the serving marker goes up only AFTER the full
        // route map is published — a resolver that misses between the
        // store and this flag still sees `serving == false` and
        // reports not-ready rather than a false "not declared" 404.
        self.runtime.set_serving(true);
        // #1268: record the exit→ready stage before the summary line.
        if let Some(t) = self.do_switch_exit_at {
            self.runtime
                .switch_gate
                .record_stage("exit_to_ready", t.elapsed());
        }
        // W4-r2: routes are live — release held requests now, not at
        // the end of install bookkeeping.
        self.end_switch_window("ok");
        self.runtime
            .set_serving_digest(live.spec.config_digest.clone());
        self.runtime.mark_served();
        self.runtime.set_active_pid(live.pid);
        // MIG-4: publish which desired workers this generation does
        // NOT serve (empty for a full generation) — readyz reports
        // them as `config-load` tenant failures. Attribution clears:
        // the exclusions carry the reporting from here.
        self.runtime
            .set_excluded_workers(self.excluded.iter().cloned().collect());
        self.publish_degraded_do();
        self.degrade_probe
            .note_full_install(Instant::now(), self.degraded_do.is_empty());
        self.clear_degrade_fallback();
        self.attributed.clear();
        self.runtime.set_attributed_workers(Vec::new());
        // #433 test seam: the new maps are live and the gate is closed,
        // but the old generation has not drained yet. A resolver here
        // must hit the new generation, never a closed old slot.
        if let Some(hook) = self
            .runtime
            .install_swap_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            hook(&self.runtime);
        }
        if let Some(old) = old {
            self.enter_draining(old, Instant::now(), false);
        }
        crate::cold_start::record_install(&live.spec.worker_endpoints, cold_workers);
        self.active = Some(live);
        // PT1: new process, new detector — cpu_prev and failure
        // streaks never carry across generation switches. PT1-r2: a
        // stale in-flight probe must not carry either (its result is
        // gen-tagged and ignored, but the flag must not block probes
        // for the new generation).
        self.runaway = None;
        self.runaway_kill = None;
        self.probe_in_flight = None;
        self.runtime.stats.readies.fetch_add(1, Ordering::Relaxed);
        // B12 instance metrics.
        let r = crate::metrics::registry();
        r.inc(
            "of_host_launches_total",
            &[("outcome", "ready"), ("reason", "none")],
            1.0,
        );
        if had_old {
            self.runtime.stats.switch_ok.fetch_add(1, Ordering::Relaxed);
            r.inc(
                "of_host_generation_switches_total",
                &[("outcome", "ok")],
                1.0,
            );
        }
        // P3c-1: serialized DO switch completed — account the bounded
        // wait + bump the switch counter (`had_old` is false here
        // because the old generation was drained pre-launch).
        if let Some(since) = self.do_wait_since.take() {
            self.runtime.stats.switch_ok.fetch_add(1, Ordering::Relaxed);
            r.inc(
                "of_host_generation_switches_total",
                &[("outcome", "ok")],
                1.0,
            );
            let waited = since.elapsed().as_secs_f64();
            r.observe(
                "of_host_do_switch_wait_seconds",
                &[("tenant", &self.tenant_id)],
                waited,
            );
            // MIG-11: last serialized-switch stage — old writer's exit
            // → new generation installed-and-serving.
            if let Some(t) = self.do_switch_exit_at.take() {
                r.observe(
                    "of_host_do_switch_stage_seconds",
                    &[("tenant", &self.tenant_id), ("stage", "exit_to_ready")],
                    t.elapsed().as_secs_f64(),
                );
            }
        }
        self.maybe_sweep_do_dirs();
        self.window.reset();
        self.backoff.reset();
        self.switch_fail_streak = 0;
        self.latched_digest = None;
        self.half_open = false;
        self.cooldown_until = None;
        self.set_retry_at(None);
        self.runtime.set_last_error(None);
        self.sweep_gen_dirs();
        if self.state != TenantState::Ready {
            self.transit(Transition::Ready);
        }
        // Issue #411: a generation that was switching is now the serving
        // one — let the converge loop publish the routes it held back.
        // Only after the Ready transition: `routes_ready` requires
        // `Ready`, and a wake consumed while the state is still `Starting`
        // would leave a cold-start tenant's routes withheld until the
        // next reload tick.
        self.runtime.notify_route_wake();
        // Scale-to-zero: residency anchor for the idle policy, and the
        // wake (if this install ended one) resolves only now — routes
        // are published and the state is Ready, so a waiter that
        // resumes resolves a serving generation.
        self.ready_since = Instant::now();
        self.hib_next_eval = Instant::now();
        self.hib_backoff.reset();
        // #464: fold this generation's probe counters on the next
        // tick (the tracker baseline is zero, so counts accrued
        // pre-install — early-flip warm traffic — fold in full),
        // then on the periodic poll cadence.
        if self
            .active
            .as_ref()
            .is_some_and(|g| g.spec.waituntil_endpoint.is_some() && g.spec.do_storage.is_some())
        {
            self.next_do_usage_poll = Instant::now();
        }
        self.finish_wake_ok();
        // #1355: the launch is settled and serving — now re-run the
        // full integrity_check in the background for any local
        // database the bounded pre-launch scan kept on quick_check.
        for (scope, databases) in integrity_rechecks {
            crate::do_snapshot::spawn_integrity_recheck(scope, databases);
        }
        tracing::info!(
            tenant = %self.tenant_id,
            gen = self.seq,
            pid = self.active.as_ref().map(|g| g.pid).unwrap_or(0),
            "generation installed"
        );
    }

    /// Terminate a generation that never got installed (stale apply or
    /// drain during launch).
    pub(in crate::supervisor) fn kill_uninstalled(&mut self, mut gen: PendingGen) {
        // #409: the leases this gen acquired fence only AFTER the
        // terminate below reaps the child (`terminate_child` waits
        // the SIGKILL reaping) — fencing up front let a successor
        // acquire the class dirs while this writer was still dying
        // through its SIGTERM grace (two writers).
        let leases = std::mem::take(&mut gen.leases);
        let placement = self.deps.placement.clone();
        let tenant = self.tenant_id.clone();
        let pid = gen.pid;
        let work_dir = gen.spec.work_dir.clone();
        let kill_grace = self.kill_grace;
        tokio::spawn(async move {
            terminate_child(&mut gen.child.inner, pid, kill_grace).await;
            Self::release_leases(&*placement, &tenant, &leases);
            let _ = std::fs::remove_dir_all(&work_dir);
        });
    }

    /// T13/H2: is `dir` still needed by anything live or about to
    /// launch? Generation dirs are per-attempt, so cleanup must never
    /// remove a directory a surviving generation or in-flight launch
    /// still references (e.g. the no-assembler identical-spec retry).
    pub(in crate::supervisor) fn dir_referenced(&self, dir: &std::path::Path) -> bool {
        let desired_reuses = self.deps.assembler.is_none()
            && self
                .desired_spec
                .as_ref()
                .is_some_and(|s| s.work_dir == dir);
        desired_reuses
            || self.active.as_ref().is_some_and(|g| g.work_dir == dir)
            || self.pending.as_ref().is_some_and(|p| p.work_dir == dir)
            || self.prepared_launch.as_ref().is_some_and(|p| {
                p.desired.work_dir == dir
                    || p.degraded_spec
                        .as_ref()
                        .is_some_and(|s| s.work_dir == dir)
            })
            || self.prewarm.as_ref().is_some_and(|p| p.work_dir == dir)
            // #409: an aborted-but-unreaped child's dir stays put
            // until the reap service retires it.
            || self.dying_pending.iter().any(|d| d.work_dir == dir)
            || self.draining.iter().any(|g| g.work_dir == dir)
    }

    pub(in crate::supervisor) fn on_launch_failed(&mut self, failure: SpawnFailure) {
        // Issue #401: the attempt resolved — free its launch slot
        // before any retry/cooldown wait so backing-off tenants do
        // not hog the host launch cap. Issue #1356: a parked
        // post-restore attempt holds leased DO state; release it too.
        self.release_launch_permit();
        self.clear_prepared_launch();
        let now = Instant::now();
        self.runtime
            .stats
            .launch_fails
            .fetch_add(1, Ordering::Relaxed);
        crate::metrics::registry().inc(
            "of_host_launches_total",
            &[("outcome", "failed"), ("reason", failure.reason)],
            1.0,
        );
        // MIG-11-r2: when the old generation was already drained
        // (`active` taken by the serialized-switch path) this failure
        // leaves NOTHING serving — the marker drops BEFORE the gate
        // releases waiters so their misses resolve `NoServing` (typed
        // 503), never the false "not declared" 404 that used to lose
        // cron triggers outright.
        if self.active.is_none() {
            // MIG-13-r3: with nothing installed, any published map can
            // only be a prewarmed generation's early-flip set — a
            // failed `!swap_needed` install left them routable to the
            // just-killed warm process. The one helper clears them
            // (serving=false first, slots closed, gate released).
            self.revoke_early_routes("failed");
        }
        // W4-r2: a failed switch launch leaves NO serving generation
        // (the old one was already drained) — release held requests
        // so they 503 now instead of burning their full budget.
        self.end_switch_window("failed");
        // MIG-11: a failed switch has no "ready" — drop the
        // exit→ready anchor so a later unrelated install cannot
        // record a bogus multi-day stage.
        self.do_switch_exit_at = None;
        // T25/M2: EVERY launch/ready failure gets a structured warn —
        // a silent workerd (real workerd exits quietly on config
        // rejection) must still leave the typed reason. The sanitized
        // stderr tail rides along when present.
        match &failure.detail {
            Some(detail) => tracing::warn!(
                tenant = %self.tenant_id,
                reason = failure.reason,
                detail = %detail,
                "launch failed; workerd stderr tail"
            ),
            None => tracing::warn!(
                tenant = %self.tenant_id,
                reason = failure.reason,
                "launch failed"
            ),
        }
        // M2: last_error carries the reason even without a stderr
        // tail — `of status` must never read a bare None.
        self.runtime.set_last_error(Some(match &failure.detail {
            Some(d) => format!("{}: {}", failure.reason, d),
            None => failure.reason.to_string(),
        }));
        // MIG-4: mine the diagnostic for `service worker-<id>`
        // attribution — reporting only; a forged name can never move
        // workers outside this tenant's desired set.
        if let Some(detail) = &failure.detail {
            self.record_attribution(detail);
        }
        if failure.reason == "timeout" {
            self.runtime
                .stats
                .ready_timeouts
                .fetch_add(1, Ordering::Relaxed);
        }
        if self.try_degrade_fallback(now) {
            return;
        }
        if self.state == TenantState::Waking {
            // Scale-to-zero: a failed WAKE launch never trips into the
            // crash/backoff machinery silently — bounded retry, then a
            // typed failure to the waiters (see `on_wake_launch_failed`).
            self.on_wake_launch_failed(failure.reason, now);
            return;
        }
        if self.half_open {
            // The single half-open attempt failed — reopen the circuit.
            self.half_open = false;
            self.window.reset();
            self.cooldown_until = Some(now + self.circuit_cooldown);
            self.set_state(TenantState::CircuitOpen);
            tracing::warn!(
                tenant = %self.tenant_id,
                reason = failure.reason,
                "half-open attempt failed; circuit reopened"
            );
            return;
        }
        let count = self.window.record(now);
        let tripped = count >= self.fail_threshold;
        if self.active.is_some() {
            // A failed switch never trips the circuit: the old generation
            // keeps serving and we retry with backoff — but BOUNDED
            // (T13/M4): after `max_switch_failures` consecutive failures
            // the tenant latches `SwitchFailed`, retries stop, and a new
            // Apply re-arms. Previously this retried forever silently.
            self.runtime
                .stats
                .switch_fail
                .fetch_add(1, Ordering::Relaxed);
            crate::metrics::registry().inc(
                "of_host_generation_switches_total",
                &[("outcome", "failed")],
                1.0,
            );
            self.switch_fail_streak += 1;
            if self.switch_fail_streak >= self.max_switch_failures {
                self.set_retry_at(None);
                self.runtime
                    .stats
                    .switch_latched
                    .fetch_add(1, Ordering::Relaxed);
                // MIG-1: key the latch by the desired content digest — an
                // Apply of the same bytes stays latched, any other digest
                // (fix, revert, deletion) re-arms.
                self.latched_digest = self.desired_spec.as_ref().map(|s| s.config_digest.clone());
                self.transit(Transition::SwitchFailed);
                // MIG-7: the sanitized stderr tail rides along — the
                // 2026-11-16 incident needed pod-shell access only
                // because this line dropped `failure.detail` (the same
                // bounded tail `last_error` already carries).
                match &failure.detail {
                    Some(detail) => tracing::warn!(
                        tenant = %self.tenant_id,
                        reason = failure.reason,
                        streak = self.switch_fail_streak,
                        detail = %detail,
                        "switch retry budget exhausted; latched SwitchFailed, old generation keeps serving; workerd stderr tail"
                    ),
                    None => tracing::warn!(
                        tenant = %self.tenant_id,
                        reason = failure.reason,
                        streak = self.switch_fail_streak,
                        "switch retry budget exhausted; latched SwitchFailed, old generation keeps serving"
                    ),
                }
                return;
            }
            let delay = self.next_backoff_delay();
            self.set_retry_at(Some(now + delay));
            self.transit(Transition::LaunchFailed);
            match &failure.detail {
                Some(detail) => tracing::warn!(
                    tenant = %self.tenant_id,
                    reason = failure.reason,
                    streak = self.switch_fail_streak,
                    count,
                    detail = %detail,
                    "generation switch failed; old generation keeps serving; workerd stderr tail"
                ),
                None => tracing::warn!(
                    tenant = %self.tenant_id,
                    reason = failure.reason,
                    streak = self.switch_fail_streak,
                    count,
                    "generation switch failed; old generation keeps serving"
                ),
            }
            return;
        }
        self.sweep_gen_dirs();
        if tripped {
            self.cooldown_until = Some(now + self.circuit_cooldown);
            self.runtime
                .stats
                .circuit_opens
                .fetch_add(1, Ordering::Relaxed);
            // Ready/SwitchFailed with no active generation means
            // the old generation is already gone (post-drain
            // switch) — pass through Crashed, the same
            // Crash -> CircuitTrip sequence `on_exited` uses, so a
            // latched SwitchFailed opens the circuit instead of
            // ignoring the trip and stranding the tenant.
            if matches!(self.state, TenantState::Ready | TenantState::SwitchFailed) {
                self.transit(Transition::Crash);
            }
            self.transit(Transition::CircuitTrip);
            tracing::warn!(
                tenant = %self.tenant_id,
                count,
                reason = failure.reason,
                "failure threshold reached; circuit open"
            );
        } else if matches!(self.state, TenantState::Ready | TenantState::SwitchFailed) {
            // Post-drain failure: the old generation was already
            // drained for this switch, so nothing is serving.
            // Staying Ready would report a serving tenant with no
            // generation (and SwitchFailed never retries at all) —
            // land in Crashed with the same backoff retry, which
            // `on_tick` relaunches from.
            self.transit(Transition::Crash);
            let delay = self.next_backoff_delay();
            self.set_retry_at(Some(now + delay));
        } else {
            self.transit(Transition::LaunchFailed);
            let delay = self.next_backoff_delay();
            self.set_retry_at(Some(now + delay));
        }
    }

    pub(in crate::supervisor) fn on_exited(&mut self, id: u64, success: bool) {
        if self.active.as_ref().is_some_and(|g| g.id == id) {
            // Scale-to-zero: the serving generation died while a
            // hibernation was quiescing — that is a REAL crash (the
            // expected-exit path goes through the draining branch), so
            // return to Ready first and let the crash accounting below
            // run unchanged.
            if self.state == TenantState::Hibernating {
                self.hib = None;
                self.transit(Transition::HibernateAbort);
            }
            let gen = self.active.take().expect("checked above");
            gen.watcher.abort();
            // The crash retry owns the relaunch from here.
            self.cancel_pre_deploy();
            // #431: the exit watcher reports `Ev::Exited` only after
            // `wait()` reaped the crashed child, so the writer is
            // provably dead by now. Fence its DO leases here — leaving
            // them to lapse made every crash restart wait out the
            // lease TTL before the relaunch could acquire. Crash /
            // restart keeps the classic release-everything order (no
            // switch carry: `do_wait_since` is not open).
            Self::release_leases(&*self.deps.placement, &self.tenant_id, &gen.leases);
            let now = Instant::now();
            // PT1: per-process detector state dies with the gen; a
            // watchdog-ordered exit takes the immediate retry (its
            // replacement starts while the kill is still reaping).
            self.runaway = None;
            self.probe_in_flight = None;
            let runaway_exit = self.runaway_kill.take().is_some();
            self.runtime.stats.crashes.fetch_add(1, Ordering::Relaxed);
            // MIG-11-r2: `serving` drops BEFORE the gate releases
            // waiters and BEFORE the maps empty — a resolver can then
            // never observe "serving + empty routes" and answer the
            // false "not declared" 404; the overlap window resolves
            // `NoServing` instead.
            self.runtime.set_serving(false);
            // W4-r2: a mid-switch crash abandons the window — release.
            self.end_switch_window("crashed");
            // MIG-11: the abandoned window's stage anchor must not
            // leak into a later install's exit→ready observation.
            self.do_switch_exit_at = None;
            self.runtime.routing.store(Arc::new(BTreeMap::new()));
            self.runtime
                .qconsumer_routing
                .store(Arc::new(BTreeMap::new()));
            self.runtime.wfops_routing.store(Arc::new(BTreeMap::new()));
            self.runtime
                .wfop_token_routing
                .store(Arc::new(BTreeMap::new()));
            self.runtime.cron_routing.store(Arc::new(BTreeMap::new()));
            let count = self.window.record(now);
            // The runaway streak fuses the same breaker: `window`
            // resets on Ready, `runaway_window` does not.
            if count >= self.fail_threshold || std::mem::take(&mut self.runaway_breaker_pending) {
                self.cooldown_until = Some(now + self.circuit_cooldown);
                self.runtime
                    .stats
                    .circuit_opens
                    .fetch_add(1, Ordering::Relaxed);
                self.transit(Transition::Crash);
                self.transit(Transition::CircuitTrip);
                tracing::warn!(
                    tenant = %self.tenant_id,
                    count,
                    "crash threshold reached; circuit open"
                );
            } else {
                self.transit(Transition::Crash);
                // PT1: watchdog-ordered exits skip backoff — a spin
                // tenant's replacement must take over immediately.
                let retry_at = if runaway_exit {
                    now
                } else {
                    let delay = self.next_backoff_delay();
                    now + delay
                };
                self.set_retry_at(Some(retry_at));
                tracing::warn!(tenant = %self.tenant_id, gen = id, runaway = runaway_exit, "serving generation crashed");
            }
            for slot in gen.slots.values() {
                slot.close();
            }
            // The work dir is removed only when nothing references it:
            // per-attempt reassembly gives retries a fresh dir, but the
            // no-assembler fallback reuses this one.
            if !self.dir_referenced(&gen.work_dir) {
                let _ = std::fs::remove_dir_all(&gen.work_dir);
            }
            self.sweep_gen_dirs();
            return;
        }
        if let Some(pos) = self.draining.iter().position(|g| g.id == id) {
            let gen = self.draining.remove(pos);
            // MIG-11: `SIGTERM → exit` stage + `exit → ready` anchor
            // (consumed by install_gen).
            if gen.do_switch {
                if let Some(t) = gen.sigterm_at {
                    let elapsed = t.elapsed();
                    crate::metrics::registry().observe(
                        "of_host_do_switch_stage_seconds",
                        &[("tenant", &self.tenant_id), ("stage", "sigterm_to_exit")],
                        elapsed.as_secs_f64(),
                    );
                    self.runtime
                        .switch_gate
                        .record_stage("sigterm_to_exit", elapsed);
                }
                self.do_switch_exit_at = Some(Instant::now());
            }
            gen.watcher.abort();
            // P3c-2/W1-r4: the exit watcher proved this writer DEAD —
            // its leases can never dual-write again. DO1-r2 P0-1/P0-2:
            // departing classes get their `Final` snapshot NOW (post-
            // exit ⇒ alarm/in-flight writes are included); a class the
            // desired spec TRANSFERS away keeps its lease until the
            // commit lands — released early, the target could fence in
            // and restore a stale periodic baseline over newer data.
            // Ordering is strict: writer dead → Final commit → fence,
            // then `start_pending_launch` sees the markers immediately.
            // #1298/#1330: only a requested stop that workerd completed by
            // itself proves the databases were closed properly. A lease
            // reaches a live generation only after its writer claim, so its
            // epoch is both the lease epoch and the writer epoch here.
            let clean = success && gen.sigterm_at.is_some() && !gen.killed;
            if clean {
                for l in &gen.leases {
                    if let Err(e) =
                        crate::do_clean_exit::mark_clean_exit(&l.scope, l.epoch.0, l.epoch.0)
                    {
                        tracing::warn!(
                            tenant = %self.tenant_id,
                            class = %l.scope.class_key,
                            %e,
                            "do clean-exit marker write failed; next launch uses the full scan"
                        );
                    }
                }
            }
            let held = self.final_snapshot_departing(&gen.leases);
            // MIG-17: serialized-switch lease carry. A class the
            // desired spec still wants under the SAME worker keeps
            // its lease across the switch — the placement record
            // still names this holder, so releasing + re-acquiring
            // would burn two CAS writes (plus fencing the epoch the
            // carry could have kept) for zero fencing benefit. The
            // carry is restricted to `gen.do_switch` (a serialized
            // switch where the old writer provably died before the
            // pending launch opens dirs) — crash/restart paths keep
            // the classic release-everything order. Carried leases
            // renew via `service_do_leases` until the launch consumes
            // them; EVERYTHING else (held-departing, transfer,
            // delete) takes the original path untouched.
            let mut carried: Vec<DoLeaseEntry> = Vec::new();
            let release: Vec<DoLeaseEntry> = gen
                .leases
                .into_iter()
                .filter(|l| {
                    if held.iter().any(|h| {
                        h.scope.worker == l.scope.worker && h.scope.class_key == l.scope.class_key
                    }) {
                        return false;
                    }
                    if gen.do_switch
                        && self.do_wait_since.is_some()
                        && self.desired_still_wants(&l.scope)
                    {
                        carried.push(l.clone());
                        return false;
                    }
                    true
                })
                .collect();
            Self::release_leases(&*self.deps.placement, &self.tenant_id, &release);
            self.held_departing.extend(held);
            for l in &carried {
                let pair = (l.scope.worker.clone(), l.scope.class_key.clone());
                if clean {
                    self.carried_clean.insert(pair);
                } else {
                    self.carried_clean.remove(&pair);
                }
            }
            self.carried_leases.extend(carried);
            if !self.dir_referenced(&gen.work_dir) {
                let _ = std::fs::remove_dir_all(&gen.work_dir);
            }
            // P3c-1: serialized DO switch — old generation is fully
            // dead; the pending launch may now open the class dirs.
            if self.draining.is_empty() && self.do_wait_since.is_some() {
                self.start_pending_launch(false);
            }
        }
        self.sweep_gen_dirs();
        // Scale-to-zero: a wake waits for the hibernated generation to
        // be fully reaped (same work dir / sockets) — resume it now.
        if self.draining.is_empty() && self.wake_run.is_some() {
            self.service_wake();
        }
        // Otherwise a stale/killed generation's exit — already accounted.
    }

    /// Start a launch attempt for `desired_spec`.
    ///
    /// MIG-9: this is now only the attempt prelude — pick the full
    /// desired or the exclusion-reduced re-assembly, then hand off to
    /// `preflight_or_launch`. The `workerd test` gate (when needed)
    /// runs on a blocking-pool thread and reports back via
    /// `Ev::PreflightDone`; everything after it lives in
    /// `launch_after_preflight`. A config workerd cannot load still
    /// never reaches the serialized DO switch below, and the bounded
    /// switch-retry budget still applies — only the actor thread is
    /// no longer pinned while the check runs.
    pub(in crate::supervisor) fn start_pending_launch(&mut self, _boot: bool) {
        // #409: never launch over an aborted-but-unreaped child —
        // its leases are still held, and this attempt's pipeline
        // could re-acquire and open the class dirs while the dying
        // child still writes them. Defer; the reap service
        // re-drives the launch when the last dying child lands.
        if !self.dying_pending.is_empty() {
            self.launch_deferred = true;
            return;
        }
        if self.pending.is_some()
            || self.preflight.is_some()
            // MIG-13-r2/M3: a prewarm SPAWN in flight is already a
            // launch attempt for this desired — re-entering could
            // stack a third workerd on top of (old gen + warm spawn).
            // Once `warm` arms this call is exactly how the post-drain
            // consume runs, so it must pass then.
            || self.prewarm.as_ref().is_some_and(|p| p.warm.is_none())
        {
            return;
        }
        // Issue #1356: the attempt already finished DO placement and
        // restore, released its permit, and is waiting for one to
        // spawn. Re-admit it now; never repeat the restore.
        if self.prepared_launch.is_some() {
            if !self.admit_launch() {
                return;
            }
            if let Some(prepared) = self.prepared_launch.take() {
                self.finish_launch_after_placement(
                    prepared.desired,
                    prepared.degraded_spec,
                    prepared.integrity_rechecks,
                );
            }
            return;
        }
        let Some(desired_spec) = self.desired_spec.clone() else {
            return;
        };
        // Issue #401: every launch cause (initial boot, crash
        // restart, switch, half-open retry) passes the host-wide
        // launch cap here — before preflight and spawn. Issue #1356:
        // the permit is released around DO placement/restore in
        // `launch_after_predeploy` and re-acquired before the spawn.
        // Queued attempts re-drive from `on_tick`/`launch_notify`.
        // Wake launches already hold a wake-coordinator permit and
        // are exempt inside `admit_launch`.
        if !self.admit_launch() {
            return;
        }
        // MIG-4/MIG-9: initial attempt = the full desired, or the
        // reduced re-assembly when exclusions are already recorded
        // (identical to the old launch_attempt_spec prelude).
        let attempt: Box<TenantLaunchSpec> =
            if self.excluded.is_empty() && self.degraded_do.is_empty() {
                Box::new((*desired_spec).clone())
            } else {
                match self.assemble_excluded(&desired_spec) {
                    Ok(spec) => spec,
                    Err(why) => {
                        self.on_launch_failed(SpawnFailure {
                            reason: "assemble",
                            detail: Some(why),
                        });
                        return;
                    }
                }
            };
        self.preflight_or_launch(attempt, desired_spec);
    }

    /// MIG-9: everything `start_pending_launch` used to do AFTER the
    /// synchronous preflight — serialized DO switching (P3c-1 P0),
    /// lease acquisition, transfer handoff, snapshot/WAL restore,
    /// retry re-assembly, spawn. Runs inline when no preflight is
    /// needed, or from `on_preflight_done` once the check passes.
    ///
    /// P3c-1 P0 — serialized DO switching. A spec may only launch
    /// while NO live generation carries `do_storage` (a draining one
    /// may still be writing the shared class dirs). The ordering:
    ///   1. old generation → draining (SIGTERM → SIGKILL bound)
    ///   2. `draining` empty ⇒ old is DEAD (exit watchers fired)
    ///   3. only then the new generation launches and opens the dirs
    /// The wait is bounded (drain_timeout + kill_grace) and
    /// observable: `of_host_do_switch_waits_total` counts waiters and
    /// `of_host_do_switch_wait_seconds` records the wall-clock gap on
    /// install — during it, routing is empty (requests see the same
    /// not-ready surface as a crashed tenant).
    pub(in crate::supervisor) fn launch_after_preflight(
        &mut self,
        desired: Box<TenantLaunchSpec>,
        full_desired: &TenantLaunchSpec,
    ) {
        if self.pre_deploy_gate(&desired, full_desired) {
            return;
        }
        self.launch_after_predeploy(desired, full_desired);
    }

    /// T25/L17: bound generation-dir accumulation under `seg_dir` —
    /// keep every dir still referenced (active / pending / draining /
    /// no-assembler desired reuse) plus the NEWEST unreferenced one
    /// (diagnostics for the most recent failure); remove the rest.
    /// Dirs are removed only when no live process references them —
    /// `dir_referenced` covers the no-assembler retry-dir reuse too.
    pub(super) fn sweep_gen_dirs(&mut self) {
        let Some(seg) = &self.seg_dir else { return };
        let Ok(entries) = std::fs::read_dir(seg) else {
            return;
        };
        let mut unreferenced: Vec<PathBuf> = Vec::new();
        for e in entries.flatten() {
            let path = e.path();
            let is_gen = e
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("gen-"));
            if !is_gen || self.dir_referenced(&path) {
                continue;
            }
            unreferenced.push(path);
        }
        // Keep the newest unreferenced dir (sort by mtime desc, then
        // name) — the failed generation's config/sockets stay around
        // for post-mortem; older ones are removed.
        for dir in select_sweep_dirs(unreferenced) {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
