//! Scale to zero on the actor side: idle evaluation, hibernate, and wake.

use super::*;

// ======================= scale to zero (actor side) =======================
//
// The actor only ORCHESTRATES the fixed lifecycle stages; every
// decision is delegated to the typed mechanisms in `crate::hibernate`
// (`IdlePolicy`, `BlockerChain`, `WakeFlight`, `WakeCoordinator`).
impl Actor {
    fn gen_total_in_flight(gen: &LiveGen) -> usize {
        [
            &gen.slots,
            &gen.qconsumer_slots,
            &gen.wfops_slots,
            &gen.cron_slots,
        ]
        .iter()
        .flat_map(|m| m.values())
        // #410: hibernate/idle accounting still counts upgraded
        // sessions — only the do_switch drain ignores them.
        .map(|s| s.total_in_flight())
        .sum()
    }

    pub(super) fn gen_slot_maps(gen: &LiveGen) -> [&Arc<BTreeMap<String, Arc<EndpointSlot>>>; 4] {
        [
            &gen.slots,
            &gen.qconsumer_slots,
            &gen.wfops_slots,
            &gen.cron_slots,
        ]
    }

    /// #407: the draining counterpart of `gen_slot_maps` — the drain
    /// is only idle when HTTP, cron, queue-consumer and workflow-op
    /// slots are ALL quiet.
    fn draining_slot_maps(gen: &DrainingGen) -> [&Arc<BTreeMap<String, Arc<EndpointSlot>>>; 4] {
        [
            &gen.slots,
            &gen.qconsumer_slots,
            &gen.wfops_slots,
            &gen.cron_slots,
        ]
    }

    /// #410: a do_switch drain judges idleness on regular work only
    /// — upgraded (WebSocket) sessions were force-closed at
    /// `push_draining` and must not stretch the switch-hold window
    /// toward `drain_timeout`. Every other drain counts them.
    pub(super) fn draining_idle(gen: &DrainingGen) -> bool {
        Self::draining_slot_maps(gen)
            .iter()
            .flat_map(|m| m.values())
            .all(|s| {
                if gen.do_switch {
                    s.regular_in_flight() == 0
                } else {
                    s.total_in_flight() == 0
                }
            })
    }

    fn structural_facts(&self, gen: &LiveGen) -> crate::hibernate::StructuralFacts {
        crate::hibernate::StructuralFacts {
            durable_objects: gen.spec.do_storage.is_some(),
            cron: !gen.spec.cron_endpoints.is_empty(),
            queue_consumers: !gen.spec.qconsumer_endpoints.is_empty(),
            workflows: !gen.spec.wfops_endpoints.is_empty(),
            alarm_safe: self.runtime.alarm_safe(),
        }
    }

    /// Monitor-tick idle evaluation (stage 1 + 2 of the lifecycle).
    pub(super) fn evaluate_idle(&mut self, now: Instant) {
        use crate::hibernate::{BlockContext, BlockPhase, IdleInputs, IdleVerdict, WaitUntilFact};
        let Some(s2z) = self.s2z.clone() else {
            return;
        };
        if now < self.hib_next_eval {
            return;
        }
        let eligible = self.state == TenantState::Ready
            && self.active.is_some()
            && self.hib.is_none()
            && self.wake_run.is_none()
            && self.pending.is_none()
            && self.preflight.is_none()
            && self.pre_deploy.is_none()
            && self.prewarm.is_none()
            && self.draining.is_empty()
            && self.retry_at.is_none()
            && !self.runtime.switch_gate.active()
            && self.do_wait_since.is_none();
        if !eligible {
            self.hib_next_eval = now + s2z.blocked_recheck;
            return;
        }
        // A Ready tenant holding an unconsumed sleep marker reached
        // Ready without a wake flight (relaunch/apply path) — the
        // marker is stale, not a sleep to adapt from.
        if let Some(s) = self.auto_state.as_mut() {
            s.clear_sleep();
        }
        let Some(gen) = self.active.as_ref() else {
            return;
        };
        let in_flight = Self::gen_total_in_flight(gen);
        if in_flight > 0 {
            // In-flight work IS activity (approximation: completion
            // time is not tracked, so every evaluation touches).
            self.runtime.touch();
        }
        // Stage-4 auto policy: lazily adopt the params the config
        // carries (an `s2z` swap after boot still takes effect), feed
        // the per-tenant facts, and count budget-denied evaluations.
        if self.auto_state.is_none() {
            self.auto_state = s2z.auto.map(crate::hibernate::AutoState::new);
        }
        let auto_facts = self.auto_state.as_mut().map(|s| s.facts(now));
        if let Some(f) = auto_facts {
            self.runtime.stats.s2z_idle_window_ms.store(
                f.window.as_millis().min(u64::MAX as u128) as u64,
                Ordering::Relaxed,
            );
            self.runtime.stats.s2z_budget_remaining.store(
                self.auto_state
                    .as_mut()
                    .map(|s| s.budget_remaining(now))
                    .unwrap_or(0) as u64,
                Ordering::Relaxed,
            );
            if f.budget_refill_at.is_some() {
                crate::metrics::registry().inc(
                    "of_host_s2z_budget_deferred_total",
                    &[("tenant_id", &self.tenant_id)],
                    1.0,
                );
            }
        }
        let inputs = IdleInputs {
            now,
            last_activity: self.runtime.last_activity(),
            ready_since: self.ready_since,
            auto: auto_facts,
        };
        match s2z.policy.evaluate(&inputs) {
            IdleVerdict::Keep => {
                self.hib_next_eval = now + Duration::from_secs(3600);
            }
            IdleVerdict::DeferUntil(t) => {
                self.hib_next_eval = t.max(now + Duration::from_millis(50));
            }
            IdleVerdict::Hibernate => {
                let ctx = BlockContext {
                    in_flight,
                    structural: self.structural_facts(gen),
                    wait_until: WaitUntilFact::NotProbed,
                };
                if let Some(reason) = s2z.blockers.first_block(BlockPhase::Admission, &ctx) {
                    self.record_hibernate_blocked(reason);
                    self.hib_next_eval = now
                        + if reason.is_structural() {
                            Duration::from_secs(3600)
                        } else {
                            s2z.blocked_recheck
                        };
                } else {
                    self.begin_hibernate(now);
                }
            }
        }
    }

    fn record_hibernate_blocked(&self, reason: crate::hibernate::BlockReason) {
        self.runtime
            .stats
            .hibernate_blocked
            .fetch_add(1, Ordering::Relaxed);
        crate::metrics::registry().inc(
            "of_host_hibernate_blocked_total",
            &[("reason", reason.label())],
            1.0,
        );
    }

    /// Stage 3: close every slot, then wait for quiescence.
    fn begin_hibernate(&mut self, now: Instant) {
        let Some(s2z) = self.s2z.clone() else {
            return;
        };
        // Read BEFORE closing: a request that touches after this read
        // is observed by `service_hibernate` as an activity change.
        let activity_seq = self.runtime.activity_seq();
        let Some(gen) = self.active.as_ref() else {
            return;
        };
        for m in Self::gen_slot_maps(gen) {
            for s in m.values() {
                s.close();
            }
        }
        let wu = if gen.spec.waituntil_endpoint.is_some() {
            HibWu::NotStarted
        } else {
            HibWu::NotNeeded
        };
        self.hib = Some(HibAttempt {
            deadline: now + s2z.drain_timeout,
            activity_seq,
            gen_id: gen.id,
            wu,
        });
        self.transit(Transition::HibernateBegin);
        self.service_hibernate(now);
    }

    /// Drive the in-progress attempt as far as it goes right now.
    pub(super) fn service_hibernate(&mut self, now: Instant) {
        use crate::hibernate::WaitUntilFact;
        if self.s2z.is_none() || self.state != TenantState::Hibernating {
            self.hib = None;
            return;
        }
        let Some(att) = self.hib.as_ref() else {
            self.abort_hibernate("orphan");
            return;
        };
        let (deadline, seq0, gen_id, wu) = (att.deadline, att.activity_seq, att.gen_id, att.wu);
        let Some(gen) = self.active.as_ref().filter(|g| g.id == gen_id) else {
            self.abort_hibernate("gen_changed");
            return;
        };
        if self.runtime.wake.current().is_some() || self.runtime.activity_seq() != seq0 {
            self.abort_hibernate("traffic");
            return;
        }
        if Self::gen_total_in_flight(gen) > 0 {
            if now >= deadline {
                self.abort_hibernate("drain_timeout");
            }
            return;
        }
        match wu {
            HibWu::NotNeeded => self.try_commit(now, WaitUntilFact::NoAccounting),
            HibWu::NotStarted => {
                let Some(endpoint) = gen.spec.waituntil_endpoint.clone() else {
                    self.try_commit(now, WaitUntilFact::NoAccounting);
                    return;
                };
                self.hib_probe_seq += 1;
                let seq = self.hib_probe_seq;
                if let Some(a) = self.hib.as_mut() {
                    a.wu = HibWu::InFlight { seq };
                }
                let fetch_usage = gen.spec.do_storage.is_some();
                self.spawn_hib_probe(gen_id, seq, endpoint, fetch_usage);
            }
            HibWu::InFlight { .. } => {
                if now >= deadline {
                    self.abort_hibernate("probe_timeout");
                }
            }
            HibWu::Done(v) => {
                let fact = match v {
                    WuVerdict::Pending(0) => WaitUntilFact::Idle,
                    WuVerdict::Pending(n) => WaitUntilFact::Pending(n),
                    WuVerdict::Failed => WaitUntilFact::Unknown,
                };
                self.try_commit(now, fact);
            }
        }
    }

    /// Stage 4: commit-phase blockers, then release.
    fn try_commit(&mut self, now: Instant, wait_until: crate::hibernate::WaitUntilFact) {
        use crate::hibernate::{BlockContext, BlockPhase};
        let Some(s2z) = self.s2z.clone() else {
            return;
        };
        let Some(gen) = self.active.as_ref() else {
            self.abort_hibernate("gen_changed");
            return;
        };
        let ctx = BlockContext {
            in_flight: Self::gen_total_in_flight(gen),
            structural: self.structural_facts(gen),
            wait_until,
        };
        if let Some(reason) = s2z.blockers.first_block(BlockPhase::Commit, &ctx) {
            self.record_hibernate_blocked(reason);
            self.abort_hibernate(reason.label());
            return;
        }
        self.commit_hibernate(now);
    }

    pub(super) fn abort_hibernate(&mut self, reason: &'static str) {
        let now = Instant::now();
        self.hib = None;
        if let Some(gen) = self.active.as_ref() {
            for m in Self::gen_slot_maps(gen) {
                for s in m.values() {
                    s.reopen();
                }
            }
        }
        self.transit(Transition::HibernateAbort);
        self.runtime
            .stats
            .hibernate_aborts
            .fetch_add(1, Ordering::Relaxed);
        crate::metrics::registry().inc("of_host_hibernate_total", &[("outcome", "aborted")], 1.0);
        let recheck = self
            .s2z
            .as_ref()
            .map(|s| s.blocked_recheck)
            .unwrap_or(Duration::from_secs(30));
        // Traffic = the tenant is active (the idle policy defers it
        // naturally): re-evaluate now and forget the backoff. Any other
        // abort (commit-phase block, probe/drain timeout) backs off
        // exponentially — each attempt closes admission.
        let next = if reason == "traffic" {
            self.hib_backoff.reset();
            Duration::ZERO
        } else {
            self.hib_backoff.on_blocked_abort(recheck)
        };
        self.hib_next_eval = now + next;
        tracing::info!(
            tenant = %self.tenant_id,
            reason,
            consecutive = self.hib_backoff.consecutive(),
            next_retry_ms = next.as_millis() as u64,
            "hibernation aborted; tenant stays Ready"
        );
    }

    /// Release the generation. Its exit goes through the DRAINING
    /// branch of `on_exited` — an expected exit, never a crash.
    fn commit_hibernate(&mut self, now: Instant) {
        self.hib = None;
        self.hib_backoff.reset();
        let Some(gen) = self.active.take() else {
            return;
        };
        self.runtime.set_serving(false);
        self.runtime.clear_routes();
        self.end_switch_window("aborted");
        self.runaway = None;
        self.runaway_kill = None;
        self.probe_in_flight = None;
        self.runtime.set_active_pid(0);
        // The next launch reassembles (fresh work dir) instead of
        // reusing the hibernated generation's.
        self.attempted_once = true;
        self.transit(Transition::Hibernated);
        self.runtime
            .stats
            .hibernations
            .fetch_add(1, Ordering::Relaxed);
        self.runtime
            .stats
            .hibernated_at_ms
            .store(wall_now_ms(), Ordering::Relaxed);
        crate::metrics::registry().inc("of_host_hibernate_total", &[("outcome", "committed")], 1.0);
        // Stage 4: the committed sleep feeds the adaptive window and
        // arms the optional max-sleep deadline (a `MaxSleep` self-wake
        // refreshes a tenant that slept too long).
        if let Some(s) = self.auto_state.as_mut() {
            s.record_sleep_commit(now);
        }
        self.sleep_until = self.s2z.as_ref().and_then(|s| s.max_sleep).map(|d| now + d);
        tracing::info!(tenant = %self.tenant_id, gen = gen.id, "tenant hibernated");
        self.enter_draining(gen, now, false);
        // A wake that raced the commit is picked up here.
        if self.runtime.wake.pending().is_some() {
            self.service_wake();
        }
    }

    fn spawn_hib_probe(&mut self, gen: u64, seq: u64, endpoint: WorkerEndpoint, fetch_usage: bool) {
        let tx = self.ev_tx.clone();
        let budget = self.probe_timeout;
        tokio::spawn(async move {
            let (verdict, usage) = match tokio::time::timeout(
                budget,
                tokio::task::spawn_blocking(move || {
                    let pending = wu_pending_probe(&endpoint, budget);
                    let usage = if fetch_usage {
                        crate::do_usage::do_usage_probe(&endpoint, budget)
                    } else {
                        None
                    };
                    (pending, usage)
                }),
            )
            .await
            {
                Ok(Ok((Some(pending), usage))) => (WuVerdict::Pending(pending), usage),
                Ok(Ok((None, usage))) => (WuVerdict::Failed, usage),
                _ => (WuVerdict::Failed, None),
            };
            let _ = tx.try_send(Ev::HibProbeResult {
                gen,
                seq,
                verdict,
                usage,
            });
        });
    }

    pub(super) fn on_hib_probe_result(
        &mut self,
        gen: u64,
        seq: u64,
        verdict: WuVerdict,
        usage: Option<crate::do_usage::DoUsageSnapshot>,
    ) {
        let ok = matches!(
            &self.hib,
            Some(a) if a.gen_id == gen && matches!(a.wu, HibWu::InFlight { seq: s } if s == seq)
        );
        if !ok {
            return;
        }
        // #464: fold the bundled snapshot into the serving
        // generation's tracker before the attempt advances — the
        // commit path SIGTERMs through `enter_draining`, whose own
        // probe rounds continue the same delta chain.
        let mut deltas: Option<BTreeMap<(String, String), crate::do_usage::DoUsageCounters>> = None;
        if let Some(snapshot) = &usage {
            if let Some(active) = self.active.as_mut().filter(|g| g.id == gen) {
                deltas = Some(active.do_usage.fold(snapshot));
            }
        }
        if let Some(deltas) = deltas {
            self.runtime.record_do_usage_deltas(&deltas);
        }
        if let Some(a) = self.hib.as_mut() {
            a.wu = HibWu::Done(verdict);
        }
        self.service_hibernate(Instant::now());
    }

    // ---- wake ----

    /// Adopt the pending flight (if any) and drive it.
    pub(super) fn service_wake(&mut self) {
        use crate::hibernate::{WakeAdmission, WakeError};
        let Some(s2z) = self.s2z.clone() else {
            return;
        };
        if self.wake_run.is_none() {
            let Some(req) = self.runtime.wake.pending() else {
                return;
            };
            self.runtime.wake.claim(req.key.flight);
            self.wake_run = Some(WakeRun {
                flight: req.key.flight,
                source: req.key.source,
                started: req.started,
                deadline: req.started + s2z.wake_deadline,
                attempt: 0,
                permit: None,
            });
            match self.state {
                TenantState::Ready => {
                    self.finish_wake_ok();
                    return;
                }
                TenantState::Hibernating => {
                    self.abort_hibernate("traffic");
                    self.finish_wake_ok();
                    return;
                }
                TenantState::Hibernated | TenantState::Waking => {}
                TenantState::CircuitOpen => {
                    self.finish_wake_err(WakeError::CircuitOpen);
                    return;
                }
                TenantState::Draining | TenantState::Stopped => {
                    self.finish_wake_err(WakeError::Failed("tenant-draining"));
                    return;
                }
                _ => {
                    self.finish_wake_err(WakeError::Failed("not-asleep"));
                    return;
                }
            }
        }
        if self.state != TenantState::Hibernated {
            return;
        }
        // Wait for the hibernated generation to be fully reaped
        // (`on_exited` re-enters here).
        if !self.draining.is_empty() {
            return;
        }
        if self.desired_spec.is_none() {
            self.finish_wake_err(WakeError::Failed("no-spec"));
            return;
        }
        match s2z
            .coordinator
            .request(&self.tenant_id, &self.runtime.wake.notify)
        {
            WakeAdmission::Granted(permit) => {
                if let Some(w) = self.wake_run.as_mut() {
                    w.permit = Some(permit);
                    w.attempt = 1;
                }
                self.transit(Transition::WakeBegin);
                self.start_pending_launch(false);
            }
            WakeAdmission::Queued => {}
            WakeAdmission::Rejected => self.finish_wake_err(WakeError::Capacity),
        }
    }

    /// The launch installed — the wake succeeded.
    pub(super) fn finish_wake_ok(&mut self) {
        let Some(run) = self.wake_run.take() else {
            return;
        };
        let stats = &self.runtime.stats;
        stats.wakes.fetch_add(1, Ordering::Relaxed);
        let elapsed = run.started.elapsed();
        stats.last_wake_ms.store(
            elapsed.as_millis().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
        stats.hibernated_at_ms.store(0, Ordering::Relaxed);
        self.sleep_until = None;
        // Stage 4: the wake adapts the idle window and spends budget.
        if let Some(s) = self.auto_state.as_mut() {
            s.record_wake(Instant::now());
        }
        let r = crate::metrics::registry();
        r.inc(
            "of_host_wake_total",
            &[("source", run.source.label()), ("outcome", "ok")],
            1.0,
        );
        r.observe(
            "of_host_wake_seconds",
            &[("source", run.source.label())],
            elapsed.as_secs_f64(),
        );
        self.runtime.wake.complete(run.flight, Ok(()));
        drop(run.permit);
    }

    /// The wake failed — typed error to every waiter, never fake success.
    pub(super) fn finish_wake_err(&mut self, err: crate::hibernate::WakeError) {
        let run = self.wake_run.take();
        if let Some(s2z) = self.s2z.as_ref() {
            s2z.coordinator.cancel(&self.tenant_id);
        }
        let (completed, source) = match run {
            Some(run) => {
                let ok = self.runtime.wake.complete(run.flight, Err(err));
                let src = run.source.label();
                drop(run.permit);
                (ok, src)
            }
            None => (
                self.runtime.wake.complete_current(Err(err)).is_some(),
                crate::hibernate::WakeSourceKind::Http.label(),
            ),
        };
        if completed {
            self.runtime
                .stats
                .wake_failures
                .fetch_add(1, Ordering::Relaxed);
            crate::metrics::registry().inc(
                "of_host_wake_total",
                &[("source", source), ("outcome", err.label())],
                1.0,
            );
            tracing::warn!(tenant = %self.tenant_id, ?err, "tenant wake failed");
        }
    }

    /// A launch during `Waking` failed: bounded retry, then fail.
    pub(super) fn on_wake_launch_failed(&mut self, reason: &'static str, now: Instant) {
        use crate::hibernate::WakeError;
        let count = self.window.record(now);
        let tripped = count >= self.fail_threshold;
        self.sweep_gen_dirs();
        let (attempt, deadline, max) = match self.wake_run.as_ref() {
            Some(w) => (w.attempt, w.deadline, w.source.max_attempts()),
            None => (u32::MAX, now, 0),
        };
        if !tripped && attempt < max && now < deadline {
            if let Some(w) = self.wake_run.as_mut() {
                w.attempt += 1;
            }
            self.transit(Transition::RetryBegin);
            self.start_pending_launch(false);
            return;
        }
        if tripped {
            self.cooldown_until = Some(now + self.circuit_cooldown);
            self.runtime
                .stats
                .circuit_opens
                .fetch_add(1, Ordering::Relaxed);
            self.transit(Transition::CircuitTrip);
            self.finish_wake_err(WakeError::CircuitOpen);
        } else {
            self.transit(Transition::LaunchFailed);
            self.finish_wake_err(WakeError::Failed(reason));
        }
    }

    /// The wake deadline passed.
    pub(super) fn on_wake_deadline(&mut self) {
        self.abort_pending();
        if self.state == TenantState::Waking {
            self.transit(Transition::LaunchFailed);
        }
        self.finish_wake_err(crate::hibernate::WakeError::Timeout);
    }
}
