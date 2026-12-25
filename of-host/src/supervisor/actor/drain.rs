//! Draining generations: waitUntil grace, drain deadlines, and pending-launch aborts.

use super::*;

impl Actor {
    pub(in crate::supervisor) fn service_draining(&mut self, now: Instant) {
        // Probes to fire after the loop — `spawn_wu_probe` borrows
        // `self`, which the `&mut self.draining` iteration forbids.
        let mut probes: Vec<(u64, u64, WorkerEndpoint, bool)> = Vec::new();
        // #464: standalone final usage probes (paths that SIGTERM
        // without a waitUntil wait), fired after the loop likewise.
        let mut usage_final_probes: Vec<(u64, u64, WorkerEndpoint)> = Vec::new();
        // MIG-12-r2: hoisted out of the loop — a do_switch
        // generation's waitUntil wait is capped at the smaller
        // do-switch budget (see `effective_wu_grace`); `self` can't be
        // borrowed inside the `&mut self.draining` iteration.
        let wu_grace_do = self.wait_until_grace.min(self.do_switch_wait_until_grace);
        for gen in &mut self.draining {
            if gen.killed {
                continue;
            }
            if gen.sigterm_at.is_none() {
                // #407: idle means EVERY slot map is quiet — a busy
                // cron / qconsumer / wfops slot holds the drain open
                // (until the deadline SIGKILLs) just like HTTP does.
                let idle = Self::draining_idle(gen);
                if !idle {
                    gen.wu_idle_since = None;
                    if now >= gen.deadline {
                        self.runtime
                            .stats
                            .drain_forced
                            .fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            tenant = %self.tenant_id,
                            gen = gen.id,
                            "drain deadline exceeded; SIGKILL"
                        );
                        // MIG-12: any waitUntil work still armed dies
                        // with the process — counted as dropped.
                        Self::note_waituntil_dropped(&self.tenant_id, gen, "drain_deadline");
                        signal_process_group(gen.pid, libc::SIGKILL);
                        gen.killed = true;
                    }
                    continue;
                }
                // All-slot idle. Without a probe surface (or with the
                // grace disabled) the generation SIGTERMs exactly as
                // before — same-turn, zero added latency (MIG-11).
                // MIG-12-r2: a serialized-DO-switch generation's wait
                // is bounded by the smaller do-switch budget — its
                // drain sits inside the switch-hold window, so a full
                // `wait_until_grace` stall would blow the hold into
                // 503s. `0` on EITHER bound disables the wait here.
                let wu_grace = if gen.do_switch {
                    wu_grace_do
                } else {
                    self.wait_until_grace
                };
                if gen.waituntil.is_none() || wu_grace.is_zero() {
                    // #464: with the waitUntil wait disabled there is
                    // no bundled usage fetch — fold the final counts
                    // with one standalone probe before SIGTERM
                    // (bounded by `probe_timeout`; a failed/timed-out
                    // probe keeps last-known totals and SIGTERMs).
                    // Generations without DO storage seeded
                    // `usage_final_done`, and generations without a
                    // probe endpoint have nothing to fold — both keep
                    // the same-turn SIGTERM exactly as before.
                    if !gen.usage_final_done && gen.waituntil.is_some() {
                        if let Some((_, sent)) = gen.usage_final_probe {
                            if now.duration_since(sent) >= self.probe_timeout {
                                gen.usage_final_done = true;
                                gen.usage_final_probe = None;
                            } else {
                                continue;
                            }
                        }
                        if !gen.usage_final_done {
                            self.do_usage_seq += 1;
                            let seq = self.do_usage_seq;
                            gen.usage_final_probe = Some((seq, now));
                            usage_final_probes.push((
                                gen.id,
                                seq,
                                gen.waituntil
                                    .clone()
                                    .expect("waituntil checked non-empty above"),
                            ));
                            continue;
                        }
                    }
                    signal_process_group(gen.pid, libc::SIGTERM);
                    if gen.do_switch {
                        let elapsed = now.duration_since(gen.entered_at);
                        crate::metrics::registry().observe(
                            "of_host_do_switch_stage_seconds",
                            &[("tenant", &self.tenant_id), ("stage", "drain_to_sigterm")],
                            elapsed.as_secs_f64(),
                        );
                        self.runtime
                            .switch_gate
                            .record_stage("drain_to_sigterm", elapsed);
                    }
                    gen.sigterm_at = Some(now);
                    continue;
                }
                // MIG-12: defer SIGTERM while THIS generation's own
                // pending ctx.waitUntil work is unsettled — bounded by
                // `wu_grace` (the do-switch budget for do_switch
                // generations) from the first idle observation.
                let idle_since = *gen.wu_idle_since.get_or_insert(now);
                // `drain_timeout` is the TOTAL cap — the waitUntil wait
                // can never extend past it (spec: SIGKILL at deadline).
                if now >= gen.deadline {
                    self.runtime
                        .stats
                        .drain_forced
                        .fetch_add(1, Ordering::Relaxed);
                    Self::note_waituntil_dropped(&self.tenant_id, gen, "drain_deadline");
                    signal_process_group(gen.pid, libc::SIGKILL);
                    gen.killed = true;
                    continue;
                }
                // An in-flight probe that outlived its timeout is a
                // failure, not a stall — resolve it now (fail closed).
                if let Some((_, sent)) = gen.wu_probe {
                    if now.duration_since(sent) >= self.probe_timeout {
                        gen.wu_probe = None;
                        gen.wu_last = Some(WuVerdict::Failed);
                    }
                }
                let sigterm_clean = matches!(gen.wu_last, Some(WuVerdict::Pending(0)));
                let probe_failed = matches!(gen.wu_last, Some(WuVerdict::Failed));
                // The grace clock is capped at the drain deadline — a
                // generation that went idle just before it gets no
                // extra runway.
                let grace_deadline = (idle_since + wu_grace).min(gen.deadline);
                let grace_expired = now >= grace_deadline;
                if sigterm_clean || probe_failed || grace_expired {
                    // #464: the verdict that brought us here normally
                    // carries the bundled final fold
                    // (`on_wu_probe_result` set `usage_final_done`).
                    // The exceptions — grace expiring before the
                    // first verdict lands, or a locally-expired probe
                    // — SIGTERM through one standalone final probe
                    // (bounded by `probe_timeout`; the drain deadline
                    // above still hard-caps the wait).
                    if !gen.usage_final_done {
                        if let Some((_, sent)) = gen.usage_final_probe {
                            if now.duration_since(sent) >= self.probe_timeout {
                                gen.usage_final_done = true;
                                gen.usage_final_probe = None;
                            } else {
                                continue;
                            }
                        }
                        if !gen.usage_final_done {
                            self.do_usage_seq += 1;
                            let seq = self.do_usage_seq;
                            gen.usage_final_probe = Some((seq, now));
                            usage_final_probes.push((
                                gen.id,
                                seq,
                                gen.waituntil
                                    .clone()
                                    .expect("waituntil checked non-empty above"),
                            ));
                            continue;
                        }
                    }
                    if probe_failed {
                        Self::note_waituntil_dropped(&self.tenant_id, gen, "probe_failed");
                    } else if grace_expired && !sigterm_clean {
                        // MIG-12-r2: name the bound that fired — on a
                        // do_switch generation the smaller do-switch
                        // budget is what truncates the wait.
                        let reason = if gen.do_switch
                            && self.do_switch_wait_until_grace <= self.wait_until_grace
                        {
                            "do_switch_grace_expired"
                        } else {
                            "grace_expired"
                        };
                        Self::note_waituntil_dropped(&self.tenant_id, gen, reason);
                    }
                    signal_process_group(gen.pid, libc::SIGTERM);
                    if gen.do_switch {
                        let elapsed = now.duration_since(gen.entered_at);
                        crate::metrics::registry().observe(
                            "of_host_do_switch_stage_seconds",
                            &[("tenant", &self.tenant_id), ("stage", "drain_to_sigterm")],
                            elapsed.as_secs_f64(),
                        );
                        self.runtime
                            .switch_gate
                            .record_stage("drain_to_sigterm", elapsed);
                        // MIG-12-r2: sub-stage — the post-idle
                        // waitUntil wait INSIDE drain_to_sigterm.
                        // Only observed when the generation actually
                        // entered the wait (wu_idle_since armed).
                        if let Some(idle_since) = gen.wu_idle_since {
                            let waituntil = now.duration_since(idle_since);
                            crate::metrics::registry().observe(
                                "of_host_do_switch_stage_seconds",
                                &[("tenant", &self.tenant_id), ("stage", "waituntil_wait")],
                                waituntil.as_secs_f64(),
                            );
                            self.runtime
                                .switch_gate
                                .record_stage("waituntil_wait", waituntil);
                        }
                    }
                    gen.sigterm_at = Some(now);
                } else if gen.wu_probe.is_none() && now >= gen.wu_next_at {
                    self.wu_probe_seq += 1;
                    let seq = self.wu_probe_seq;
                    gen.wu_probe = Some((seq, now));
                    gen.wu_next_at = now + WU_PROBE_INTERVAL;
                    probes.push((
                        gen.id,
                        seq,
                        gen.waituntil
                            .clone()
                            .expect("waituntil checked non-empty above"),
                        gen.had_do_storage,
                    ));
                }
            } else if now >= gen.sigterm_at.expect("checked") + self.kill_grace
                // #410: a do_switch generation that ignored SIGTERM
                // is force-killed at its hold-capped deadline too,
                // not one kill-grace past it — the deadline already
                // reserves the launch remainder inside the hold.
                || (gen.do_switch && now >= gen.deadline)
            {
                signal_process_group(gen.pid, libc::SIGKILL);
                gen.killed = true;
            }
        }
        for (gen, seq, endpoint, fetch_usage) in probes {
            self.spawn_wu_probe(gen, seq, endpoint, fetch_usage);
        }
        for (gen, seq, endpoint) in usage_final_probes {
            self.spawn_do_usage_probe(gen, seq, endpoint, true);
        }
    }

    /// MIG-12-r2: the waitUntil grace that binds THIS draining
    /// generation — a serialized-DO-switch generation is capped at
    /// the smaller do-switch budget because its drain extends the
    /// switch-hold window; every other generation uses the global
    /// `wait_until_grace`. `0` on the applicable bound disables the
    /// wait (idle → same-turn SIGTERM).
    pub(super) fn effective_wu_grace(&self, gen: &DrainingGen) -> Duration {
        if gen.do_switch {
            self.wait_until_grace.min(self.do_switch_wait_until_grace)
        } else {
            self.wait_until_grace
        }
    }

    /// #410: the drain deadline budget for a generation entering
    /// draining. Non-switch drains keep the full `drain_timeout`.
    /// A do_switch drain sits inside the switch-hold window (held
    /// requests 503 at `switch_hold_budget`), so its total idle
    /// wait is capped at `budget - effective do-switch grace` —
    /// leaving the grace-sized remainder for the new generation's
    /// launch before held requests time out — and never above
    /// `drain_timeout`. `None`/zero budget (holding disabled)
    /// leaves the deadline unbounded by the hold.
    fn effective_drain_timeout(&self, do_switch: bool) -> Duration {
        if !do_switch {
            return self.drain_timeout;
        }
        match self.switch_hold_budget {
            Some(budget) if !budget.is_zero() => {
                let grace = self.wait_until_grace.min(self.do_switch_wait_until_grace);
                self.drain_timeout.min(budget.saturating_sub(grace))
            }
            _ => self.drain_timeout,
        }
    }

    /// MIG-12: count the drop + one structured WARN. `pending` is the
    /// last observed count — `pending_known=false` when none was ever
    /// established (never probed; last probe Failed), so an unknown
    /// count is never emitted as a real number. Never tenant payload.
    fn note_waituntil_dropped(tenant: &str, gen: &DrainingGen, reason: &'static str) {
        if gen.waituntil.is_none() {
            return;
        }
        crate::metrics::registry().inc(
            "of_host_waituntil_dropped_total",
            &[("reason", reason)],
            1.0,
        );
        let (pending, pending_known) = match gen.wu_last {
            Some(WuVerdict::Pending(n)) => (n, true),
            _ => (0, false),
        };
        tracing::warn!(
            tenant = %tenant,
            gen = gen.id,
            pending,
            pending_known,
            reason,
            "waitUntil work dropped: generation signalled with pending or unknown waitUntil"
        );
    }

    /// MIG-12: fire the bounded aggregate probe off-actor (same model
    /// as the heartbeat probe — spawn_blocking on a fixed timeout,
    /// result through `Ev::WuProbeResult`). #464: when `fetch_usage`
    /// is set (the draining generation declares DO storage), the same
    /// blocking round also fetches `/of/do-usage`, so the verdict
    /// that SIGTERMs the generation carries the final counters —
    /// folding them needs no extra drain latency beyond this probe.
    fn spawn_wu_probe(&mut self, gen: u64, seq: u64, endpoint: WorkerEndpoint, fetch_usage: bool) {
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
                // Join error, probe panic, IO error, bad reply —
                // everything non-Pending is a failed probe (fail
                // closed, never a hang).
                _ => (WuVerdict::Failed, None),
            };
            let _ = tx.try_send(Ev::WuProbeResult {
                gen,
                seq,
                verdict,
                usage,
            });
        });
    }

    /// MIG-12: the probe landed — only the registered (gen, seq)
    /// accepts it; a stale result never moves a newer generation.
    /// Then re-service draining so `Pending(0)` SIGTERMs in the same
    /// turn rather than waiting out `WU_PROBE_INTERVAL`.
    /// #464: the bundled usage snapshot folds into this generation's
    /// tracker BEFORE the drain re-services, so a SIGTERM decided
    /// off this verdict already carries the final counts; failed
    /// usage fetches keep the last-known totals.
    pub(super) fn on_wu_probe_result(
        &mut self,
        gen: u64,
        seq: u64,
        verdict: WuVerdict,
        usage: Option<crate::do_usage::DoUsageSnapshot>,
    ) {
        let now = Instant::now();
        let found = self
            .draining
            .iter_mut()
            .any(|g| g.id == gen && matches!(g.wu_probe, Some((s, _)) if s == seq));
        if !found {
            return;
        }
        let mut deltas: Option<BTreeMap<(String, String), crate::do_usage::DoUsageCounters>> = None;
        if let Some(g) = self.draining.iter_mut().find(|g| g.id == gen) {
            g.wu_probe = None;
            g.wu_last = Some(verdict);
            g.wu_next_at = now + WU_PROBE_INTERVAL;
            if g.had_do_storage {
                // Every wu probe round attempts the bundled usage
                // fetch (see `spawn_wu_probe`), success or failure —
                // the final pre-SIGTERM fold has landed either way.
                g.usage_final_done = true;
                if let Some(snapshot) = &usage {
                    deltas = Some(g.do_usage.fold(snapshot));
                }
            }
        }
        if let Some(deltas) = deltas {
            self.runtime.record_do_usage_deltas(&deltas);
        }
        self.service_draining(now);
    }

    // ---- drain ----

    pub(in crate::supervisor) fn begin_drain(&mut self, undeploy: bool) {
        if self.state == TenantState::Stopped {
            return;
        }
        self.undeploy |= undeploy;
        self.transit(Transition::BeginDrain);
        // Scale-to-zero: waiters get a typed failure (never a hang or a
        // fake success), the queue slot is withdrawn, and a quiescing
        // attempt is simply folded into the drain below.
        self.hib = None;
        if let Some(s) = &self.s2z {
            s.coordinator.cancel(&self.tenant_id);
        }
        // Issue #401: a draining tenant never launches again — leave
        // the admission queue (the held permit frees via abort below).
        self.launch_waiting = false;
        if let Some(c) = &self.launch_coordinator {
            c.cancel(&self.tenant_id);
        }
        self.finish_wake_err(crate::hibernate::WakeError::Failed("tenant-draining"));
        self.desired_spec = None;
        self.set_retry_at(None);
        self.cooldown_until = None;
        self.half_open = false;
        self.do_wait_since = None;
        self.do_switch_exit_at = None;
        // MIG-11-r2: drain means nothing keeps serving — held
        // waiters must resolve `NoServing`, not the false-404 branch.
        self.runtime.set_serving(false);
        // W4-r2: tenant drain abandons any open switch window —
        // held requests release into the honest not-ready surface.
        self.end_switch_window("aborted");
        self.abort_pending();
        let now = Instant::now();
        if let Some(active) = self.active.take() {
            self.enter_draining(active, now, false);
        }
        self.check_stopped();
    }

    pub(in crate::supervisor) fn abort_pending(&mut self) {
        // Issue #401: the aborted attempt frees its launch slot now;
        // a superseding launch re-admits through `admit_launch`.
        self.release_launch_permit();
        // Issue #1356: a prepared attempt never spawned; drop it and
        // release its restored leases (below, with pending_do_leases).
        self.prepared_launch = None;
        // MIG-9: an in-flight preflight is NOT a JoinHandle abort —
        // spawn_blocking ignores it once running. Flip the cancel flag
        // instead: the check's wait loop group-kills + reaps the child
        // inside one tick, then reports `Cancelled` (stale seq → the
        // late verdict is dropped when it lands).
        if let Some(ctx) = self.preflight.take() {
            ctx.cancel.store(true, Ordering::SeqCst);
        }
        self.cancel_pre_deploy();
        if let Some(pending) = self.pending.take() {
            pending.task.abort();
            // #409: `abort()` only SCHEDULES cancellation — the
            // future (and its kill-on-drop child guard) drops when
            // the task next runs, and the orphan collector reaps
            // after that. Fencing the leases now let generation C
            // acquire and restore/replace the class dirs while B
            // was still writing them. Park the attempt in
            // `dying_pending` instead: `service_dying_pending`
            // fences strictly after the child is reaped, and every
            // launch in between is deferred.
            self.dying_pending.push(DyingPending {
                task: Some(pending.task),
                pid: None,
                child_pid: Some(pending.child_pid),
                leases: pending.leases,
                work_dir: pending.work_dir.clone(),
                // MIG-13-r3: an aborted swap leaves the warm gen's
                // dir spent — retired at reap, not under the child.
                retire_dir: pending.prewarm_swap,
                aborted_at: Instant::now(),
            });
        }
        if let Some(mut ctx) = self.prewarm.take() {
            let task = ctx.task.take();
            if let Some(t) = &task {
                t.abort();
            }
            let (pid, leases) = match &ctx.warm {
                Some(w) => (Some(w.gen.pid), w.gen.leases.clone()),
                None => (None, Vec::new()),
            };
            // Parked warm: the pid is known. Spawn in flight: the
            // pid arrives through the sink `launch_one` publishes.
            let child_pid = if pid.is_some() {
                None
            } else {
                Some(ctx.child_pid.clone())
            };
            let work_dir = ctx.work_dir.clone();
            // A spawned warm generation dies on its own kill-on-drop
            // guard when the ctx drops — it was never installed or
            // routed. The dir retire waits for the reap (#409),
            // like the pending path above.
            drop(ctx);
            self.dying_pending.push(DyingPending {
                task,
                pid,
                child_pid,
                leases,
                work_dir,
                retire_dir: true,
                aborted_at: Instant::now(),
            });
        }
        // MIG-13: with NO live generation, any still-published route
        // map can only be early-flip slots of a prewarmed generation
        // whose process just died (or a dead gen's stale map) —
        // revoked through the one helper so held requests never
        // resolve to a killed socket. When `active` is alive the maps
        // belong to it and stay untouched.
        self.revoke_early_routes("aborted");
        // Pre-spawn leases only: no child exists for this set yet
        // (the spawn task that would own it is the dying entry
        // above, already holding its own moved leases), so fencing
        // now cannot race a writer.
        if !self.pending_do_leases.is_empty() {
            Self::release_leases(
                &*self.deps.placement,
                &self.tenant_id,
                &self.pending_do_leases,
            );
            self.pending_do_leases.clear();
        }
        // MIG-17-r2 (H2): an aborted pending also retires the
        // serialized-switch carry — same departing/release path as
        // every other carry exit (no lease survives the attempt it
        // belonged to).
        self.drain_carried();
        self.release_probed();
    }

    /// #409: reap service for aborted attempts. An entry completes
    /// only when its task has finished (the future — and its
    /// kill-on-drop child guard — actually dropped) AND its child
    /// pid is gone (reaped by tokio's orphan collector, not merely
    /// signalled). Only then are its leases fenced and its spent
    /// gen dir retired — the same writer-dead proof the draining
    /// exit path (`on_exited`) waits for. The pid proof is bounded:
    /// past `kill_grace` + 10 s with the task finished (SIGKILL was
    /// delivered at the drop; the remaining state can only be an
    /// unreaped zombie) the entry completes with a warning instead
    /// of gating the tenant forever. A task that has NOT finished
    /// never completes — its child is still owned by live code.
    /// Polled from `on_tick` (woken every `WARM_WATCH_INTERVAL`
    /// while dying entries exist, like the parked-warm death poll).
    pub(super) fn service_dying_pending(&mut self) {
        if self.dying_pending.is_empty() {
            return;
        }
        let bound = self.kill_grace + Duration::from_secs(10);
        let mut completed_any = false;
        let mut i = 0;
        while i < self.dying_pending.len() {
            let (reaped, timed_out) = {
                let d = &self.dying_pending[i];
                let task_done = d.task.as_ref().is_none_or(|t| t.is_finished());
                let pid = d.pid.or_else(|| {
                    d.child_pid.as_ref().and_then(|s| {
                        let v = s.load(Ordering::SeqCst);
                        (v != 0).then_some(v)
                    })
                });
                let pid_dead = pid.is_none_or(|p| !crate::launch::pid_alive(p));
                let timed_out = task_done && d.aborted_at.elapsed() > bound;
                (task_done && (pid_dead || timed_out), timed_out && !pid_dead)
            };
            if !reaped {
                i += 1;
                continue;
            }
            let d = self.dying_pending.remove(i);
            if timed_out {
                tracing::warn!(
                    tenant = %self.tenant_id,
                    classes = d.leases.len(),
                    "aborted pending child not reaped within bound after task drop (SIGKILL already delivered at the drop, so the pid cannot run); releasing leases anyway"
                );
            }
            Self::release_leases(&*self.deps.placement, &self.tenant_id, &d.leases);
            if d.retire_dir {
                self.retire_prewarm_dir(&d.work_dir);
            }
            completed_any = true;
        }
        if completed_any {
            self.check_stopped();
            if self.dying_pending.is_empty() && self.launch_deferred {
                self.launch_deferred = false;
                // Only states whose launch drives were already
                // admitted resume here — a hibernating/hibernated or
                // draining tenant must not be launched by a reap.
                if matches!(
                    self.state,
                    TenantState::Starting
                        | TenantState::Ready
                        | TenantState::SwitchFailed
                        | TenantState::Waking
                ) {
                    self.start_pending_launch(false);
                }
            }
        }
    }

    /// MIG-17-r2 (H2): drain the serialized-switch carry through the
    /// normal departing path — a `Final` snapshot attempt for classes
    /// that leave ownership, release for every entry not held back
    /// for a pending commit, `held_departing` for the rest. The
    /// `carried_lost` set only clears (its leases were already fenced
    /// when voided). Used by abort/freeze/do_storage-None paths —
    /// every exit from the carry leaves no lease dangling.
    pub(super) fn drain_carried(&mut self) {
        self.carried_clean.clear();
        if self.carried_leases.is_empty() && self.carried_lost.is_empty() {
            return;
        }
        let leftover = std::mem::take(&mut self.carried_leases);
        self.carried_lost.clear();
        let held = self.final_snapshot_departing(&leftover);
        let release: Vec<DoLeaseEntry> = leftover
            .into_iter()
            .filter(|l| {
                !held.iter().any(|h| {
                    h.scope.worker == l.scope.worker && h.scope.class_key == l.scope.class_key
                })
            })
            .collect();
        Self::release_leases(&*self.deps.placement, &self.tenant_id, &release);
        self.held_departing.extend(held);
    }

    pub(in crate::supervisor) fn push_draining(
        &mut self,
        gen: LiveGen,
        now: Instant,
        do_switch: bool,
    ) {
        // #407: close EVERY slot map (cron / qconsumer / wfops too) so
        // no new scheduled work lands on the dying generation, and
        // keep the maps in the DrainingGen so `service_draining` can
        // wait for that in-flight work to finish.
        for m in Self::gen_slot_maps(&gen) {
            for slot in m.values() {
                slot.close();
            }
        }
        // #410: on the serialized-DO-switch path, upgraded sessions
        // must not hold the drain: force-close them now (ingress
        // tunnels answer 1001 "going away"; clients reconnect to the
        // new generation). Other drains keep counting them (below).
        if do_switch {
            for m in Self::gen_slot_maps(&gen) {
                for slot in m.values() {
                    slot.force_close_upgraded();
                }
            }
        }
        // DO1-r2 P0-1: NO final snapshot here — closing the slots only
        // stops NEW requests; in-flight handlers and workerd's alarm
        // scheduler can still write until the process actually exits.
        // The departing snapshot moved to `on_exited`'s reap so the
        // ordering is strictly: writer dead → Final commit → release.
        self.draining.push(DrainingGen {
            id: gen.id,
            pid: gen.pid,
            slots: gen.slots,
            qconsumer_slots: gen.qconsumer_slots,
            wfops_slots: gen.wfops_slots,
            cron_slots: gen.cron_slots,
            entered_at: now,
            deadline: now + self.effective_drain_timeout(do_switch),
            sigterm_at: None,
            killed: false,
            watcher: gen.watcher,
            work_dir: gen.work_dir,
            had_do_storage: gen.spec.do_storage.is_some(),
            do_switch,
            leases: gen.leases,
            waituntil: gen.spec.waituntil_endpoint.clone(),
            wu_idle_since: None,
            wu_probe: None,
            wu_last: None,
            wu_next_at: now,
            do_usage: gen.do_usage,
            usage_final_done: gen.spec.do_storage.is_none(),
            usage_final_probe: None,
        });
    }

    /// MIG-11: the ONLY way a generation enters draining — push +
    /// immediate drain service in one call, so an idle generation is
    /// SIGTERMed in the same actor turn. The serialized DO switch and
    /// install paths used to push and then wait for `drain_notify`
    /// (never fires when in-flight is already 0) or the next monitor
    /// tick before signalling — that latency WAS most of the measured
    /// switch window.
    pub(in crate::supervisor) fn enter_draining(
        &mut self,
        gen: LiveGen,
        now: Instant,
        do_switch: bool,
    ) {
        self.push_draining(gen, now, do_switch);
        self.service_draining(now);
    }
}
