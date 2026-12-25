//! Timer-driven work: sampling, liveness and usage probes, runaway kills, and the next wake.

use super::*;

impl Actor {
    // ---- timers ----

    pub(in crate::supervisor) fn on_tick(&mut self) {
        let now = Instant::now();
        // #409: aborted attempts release their leases (and any
        // deferred launch resumes) only once the reap proof lands.
        self.service_dying_pending();
        // Issue #401: re-drive a launch queued behind the host cap
        // (poll cadence from `next_wake`; `launch_notify` usually
        // wins the race, this is the backstop).
        self.drive_queued_launch();
        // #464: periodic DO-usage poll of the active generation.
        self.drive_do_usage_poll(now);
        // Scale-to-zero hooks (all inert while `s2z` is None).
        if self.hib.is_some() {
            self.service_hibernate(now);
        }
        if self.wake_run.as_ref().is_some_and(|w| now >= w.deadline) {
            self.on_wake_deadline();
        }
        self.evaluate_idle(now);
        // Stage 4: a hibernated tenant past its max-sleep bound wakes
        // itself — the wake goes through the normal flight/coordinator
        // path (source `max-sleep`), just with nobody waiting on it.
        if self.state == TenantState::Hibernated && self.sleep_until.is_some_and(|t| now >= t) {
            self.sleep_until = None;
            self.runtime
                .wake
                .join(crate::hibernate::WakeSourceKind::MaxSleep);
            self.service_wake();
        }
        if self.state == TenantState::Ready && now >= self.next_monitor {
            self.next_monitor = now + self.monitor_interval;
            self.sample_active(now);
        }
        if matches!(
            self.state,
            TenantState::Crashed | TenantState::Starting | TenantState::Ready
        ) && self.pending.is_none()
            && self.retry_at.is_some_and(|t| now >= t)
        {
            self.set_retry_at(None);
            self.transit(Transition::RetryBegin);
            self.start_pending_launch(true);
        }
        if self.state == TenantState::CircuitOpen && self.cooldown_until.is_some_and(|t| now >= t) {
            self.cooldown_until = None;
            self.half_open = true;
            self.runtime
                .stats
                .half_open_attempts
                .fetch_add(1, Ordering::Relaxed);
            self.transit(Transition::CooldownEnd);
            self.start_pending_launch(true);
        }
        // MIG-13-r2/H2: the parked warm generation has no exit
        // watcher — its child lives inside `prewarm` so the swap can
        // still terminate it — so this tick poll IS its death
        // detection. A dead warm process must never keep serving
        // early-flip routes.
        let warm_dead = self
            .prewarm
            .as_mut()
            .and_then(|ctx| ctx.warm.as_mut())
            .and_then(|w| w.gen.child.inner.try_wait().ok().flatten())
            .is_some();
        if warm_dead {
            tracing::warn!(
                tenant = %self.tenant_id,
                "prewarmed generation exited while parked"
            );
            // Drop the ctx — the kill-on-drop guard is a no-op on an
            // already-dead group; the gen dir is retired below once
            // unreferenced.
            let ctx = self.prewarm.take();
            // MIG-13-r3: a parked-then-dead warm generation is a
            // FAILED prewarm episode — count it, burn the flag so the
            // same desired retries on the serialized path, and revoke
            // every early-flip route BEFORE a held request can resolve
            // to the dead socket (fail closed — see `revoke_early_routes`).
            self.prewarm_burned = true;
            crate::metrics::registry().inc(
                "of_host_prewarm_total",
                &[("tenant", &self.tenant_id), ("outcome", "failed")],
                1.0,
            );
            self.revoke_early_routes("failed");
            if let Some(ctx) = ctx {
                self.retire_prewarm_dir(&ctx.work_dir);
            }
            // H2-r2: the SAME failure handling as a launch failure —
            // a still-serving old generation keeps its routes and the
            // bounded streak/latch applies; with none live this is
            // the fail-closed circuit path.
            self.on_launch_failed(SpawnFailure {
                reason: "warm-exited",
                detail: None,
            });
        }
        // MIG-13-r2/L2: the whole prewarm episode is capped — a warm
        // process (or in-flight spawn) older than `prewarm_ttl` is
        // killed and the switch continues on the serialized path.
        // MIG-13-r3: NEVER inside the switch-hold window — once the
        // gate is open the armed warm generation is load-bearing (its
        // early-flip routes are live); killing it mid-drain pointed
        // those routes at a dead socket (the r2 502). The episode is
        // still bounded: `drain_timeout` caps the gate window and the
        // swap's own deadlines bound it after consume.
        if self
            .prewarm
            .as_ref()
            .is_some_and(|ctx| now >= ctx.expires_at)
            && !self.runtime.switch_gate.active()
        {
            let mut ctx = self.prewarm.take().expect("expires checked");
            if let Some(t) = ctx.task.take() {
                t.abort();
            }
            let work_dir = ctx.work_dir.clone();
            // `ctx.warm` drops here — the GroupChild guard SIGKILLs
            // the parked process group.
            drop(ctx);
            self.prewarm_burned = true;
            crate::metrics::registry().inc(
                "of_host_prewarm_total",
                &[("tenant", &self.tenant_id), ("outcome", "expired")],
                1.0,
            );
            // MIG-13-r3: early-flip routes may already be live —
            // revoke them (fail closed) and retire the spent gen dir
            // deterministically, same as every other abandon path.
            self.revoke_early_routes("aborted");
            self.retire_prewarm_dir(&work_dir);
            tracing::warn!(
                tenant = %self.tenant_id,
                ttl_ms = self.prewarm_ttl.as_millis() as u64,
                "prewarm expired; falling back to serialized switch"
            );
            // Same-turn retry — the serialized path owns the switch.
            self.set_retry_at(Some(now));
        }
        self.service_do_leases(now);
        self.service_pre_deploy();
        self.service_degrade_probe(now);
        self.service_do_snapshots();
        self.service_do_wal();
        self.service_departing_snapshots();
        self.service_draining(now);
        self.check_stopped();
    }

    pub(in crate::supervisor) fn sample_active(&mut self, now: Instant) {
        let Some(active) = &self.active else { return };
        let active_pid = active.pid;
        let active_gen_id = active.id;
        let limits = active.spec.limits;
        let rw_cfg = limits.runaway;
        let hb_ep = active.spec.heartbeat_endpoint.clone();
        let usage = self.deps.sampler.sample(active_pid);
        if let Some(rss) = usage.rss_bytes {
            self.runtime
                .stats
                .last_rss_bytes
                .store(rss, Ordering::Relaxed);
        }
        if let Some(fds) = usage.fds {
            self.runtime.stats.last_fds.store(fds, Ordering::Relaxed);
        }
        // P3c-1: bounded DO storage stats + lifecycle sweep on the
        // monitor cadence (idempotent; stat entries capped).
        if self
            .active
            .as_ref()
            .is_some_and(|g| g.spec.do_storage.is_some())
            || self.do_tenant_dir.is_some()
        {
            self.stat_do_dirs();
            self.maybe_sweep_do_dirs();
        }
        self.enforce_limits(now, &usage);

        // PT1/PT1-r2 runaway watchdog — dual-signal kill. Only
        // evaluated while Ready (monitor tick); single-signal states
        // are metrics, never kills. SIGKILL the whole group: a
        // spinning event loop cannot drain, and the crash path owns
        // the reap + breaker accounting + immediate replacement.
        // Probes run OFF the actor (spawn_blocking + total-budget
        // timeout, result as Ev::ProbeResult) so a slow wedge never
        // stalls this tenant's commands — or, with many runaway
        // tenants, the runtime's worker threads.
        if self.runaway_kill.is_some() {
            self.check_runaway_kill_stuck(now);
        } else if rw_cfg.is_some() && hb_ep.is_some() {
            let rw_cfg = rw_cfg.unwrap();
            let hb_ep = hb_ep.unwrap();
            let verdict = self
                .runaway
                .get_or_insert_with(|| crate::runaway::RunawayDetector::new(rw_cfg))
                .observe_cpu(now, usage.cpu_seconds);
            self.runtime
                .stats
                .runaway_last_verdict
                .store(verdict.code(), Ordering::Relaxed);
            if matches!(verdict, crate::runaway::RunawayVerdict::CpuUnavailable) {
                self.runtime
                    .stats
                    .runaway_cpu_unavailable
                    .fetch_add(1, Ordering::Relaxed);
            }
            if verdict == crate::runaway::RunawayVerdict::Runaway {
                self.runtime
                    .stats
                    .runaway_kills
                    .fetch_add(1, Ordering::Relaxed);
                // Repeated runaways inside fail_window must fuse the
                // breaker — the crash window alone resets on every
                // successful reinstall, so the streak lives in its
                // own window.
                if self.runaway_window.record(now) >= self.fail_threshold {
                    self.runaway_breaker_pending = true;
                }
                tracing::warn!(
                    tenant = %self.tenant_id,
                    gen = active_gen_id,
                    pid = active_pid,
                    "runaway tenant: sustained CPU saturation + dead event loop; SIGKILL process group"
                );
                crate::launch::signal_process_group(active_pid, libc::SIGKILL);
                self.runaway_kill = Some(RunawayKillMark {
                    gen: active_gen_id,
                    pid: active_pid,
                    since: now,
                    resends: 0,
                });
                // No pending launch here: the SIGKILLed generation's
                // exit event drives the normal crash path — the kill
                // marker makes its retry immediate rather than
                // backoff-paced.
            } else {
                // PT1-r2: an in-flight probe whose result never lands
                // (task lost, channel full, join error) must not gate
                // detection forever — expiry counts as a failed probe
                // (fail closed) and frees the slot.
                if let Some((gen, seq, since)) = self.probe_in_flight {
                    if gen == active_gen_id
                        && now.duration_since(since) >= rw_cfg.heartbeat_timeout * 2
                    {
                        self.probe_in_flight = None;
                        let _ = seq;
                        if let Some(det) = &mut self.runaway {
                            det.note_probe(false);
                        }
                        self.runtime
                            .stats
                            .runaway_heartbeat_failures
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                // CPU gate: probe only when the detector already has a
                // saturation candidate (or an open failure streak).
                let should = self.runaway.as_ref().is_some_and(|d| d.should_probe());
                if should
                    && self.probe_in_flight.is_none()
                    && tokio::runtime::Handle::try_current().is_ok()
                {
                    self.probe_seq += 1;
                    let seq = self.probe_seq;
                    self.probe_in_flight = Some((active_gen_id, seq, now));
                    self.runtime
                        .stats
                        .runaway_probes
                        .fetch_add(1, Ordering::Relaxed);
                    let probe = self.deps.heartbeat.clone();
                    let tx = self.ev_tx.clone();
                    let budget = rw_cfg.heartbeat_timeout;
                    tokio::spawn(async move {
                        let ok = match tokio::time::timeout(
                            budget,
                            tokio::task::spawn_blocking(move || probe.probe(&hb_ep, budget)),
                        )
                        .await
                        {
                            // Join error or probe panic — fail closed.
                            Ok(r) => r.unwrap_or(false),
                            Err(_) => false,
                        };
                        let _ = tx.try_send(Ev::ProbeResult {
                            gen: active_gen_id,
                            seq,
                            ok,
                        });
                    });
                }
            }
        }
        self.drive_do_liveness(now);
    }

    /// Stage 4a: keep proof-of-life fresh for the active generation.
    /// Probes run OFF the actor (same shape as the runaway heartbeat) so
    /// a wedged workerd never blocks this tenant's commands.
    pub(in crate::supervisor) fn drive_do_liveness(&mut self, now: Instant) {
        let Some(max_stall) = self.do_liveness else {
            return;
        };
        let Some(active) = &self.active else { return };
        let gen = active.id;
        if active.leases.is_empty() {
            return; // no placement lease to protect
        }
        let Some(ep) = active
            .spec
            .heartbeat_endpoint
            .clone()
            .or_else(|| active.spec.waituntil_endpoint.clone())
        else {
            if !self.live_no_signal_warned {
                self.live_no_signal_warned = true;
                tracing::warn!(
                    tenant = %self.tenant_id,
                    "do liveness watchdog enabled but the active generation renders neither a heartbeat nor a waituntil endpoint; watchdog is inert (renewals never withheld)"
                );
            }
            return;
        };
        if !matches!(self.live_ok, Some((g, _)) if g == gen) {
            self.live_ok = Some((gen, now)); // seed: counted from first sight
        }
        let budget = (max_stall / 4).clamp(Duration::from_millis(100), Duration::from_secs(2));
        if let Some((g, _, sent)) = self.live_probe {
            if g != gen || now.duration_since(sent) >= budget * 2 {
                self.live_probe = None; // lost/stale: a miss, never proof
            }
        }
        if self.live_probe.is_none() && tokio::runtime::Handle::try_current().is_ok() {
            self.live_seq += 1;
            let seq = self.live_seq;
            self.live_probe = Some((gen, seq, now));
            let probe = self.deps.heartbeat.clone();
            let tx = self.ev_tx.clone();
            tokio::spawn(async move {
                let ok = match tokio::time::timeout(
                    budget,
                    tokio::task::spawn_blocking(move || probe.probe(&ep, budget)),
                )
                .await
                {
                    Ok(r) => r.unwrap_or(false),
                    Err(_) => false,
                };
                let _ = tx.try_send(Ev::LiveProbeResult { gen, seq, ok });
            });
        }
    }

    pub(in crate::supervisor) fn on_live_probe_result(&mut self, gen: u64, seq: u64, ok: bool) {
        if matches!(self.live_probe, Some((g, s, _)) if g == gen && s == seq) {
            self.live_probe = None;
        }
        if ok && self.active.as_ref().is_some_and(|g| g.id == gen) {
            self.live_ok = Some((gen, Instant::now()));
        }
    }

    /// Stage 4a: true while the ACTIVE generation has produced no proof
    /// of life for `max_stall` (never true while the watchdog is off or
    /// before the first observation of the generation).
    pub(in crate::supervisor) fn do_workerd_stalled(&self, now: Instant) -> bool {
        let (Some(max_stall), Some(active)) = (self.do_liveness, &self.active) else {
            return false;
        };
        matches!(self.live_ok, Some((g, at))
            if g == active.id && now.saturating_duration_since(at) >= max_stall)
    }

    /// PT1-r2: the probe landed — clear the in-flight slot for THIS
    /// probe and fold the result into the streak, but only for the
    /// generation it actually probed: a stale result must never
    /// poison the fresh detector of a replacement generation.
    pub(super) fn on_probe_result(&mut self, gen: u64, seq: u64, ok: bool) {
        if matches!(self.probe_in_flight, Some((g, s, _)) if g == gen && s == seq) {
            self.probe_in_flight = None;
        }
        if self.active.as_ref().is_some_and(|g| g.id == gen) {
            if !ok {
                self.runtime
                    .stats
                    .runaway_heartbeat_failures
                    .fetch_add(1, Ordering::Relaxed);
            }
            if let Some(det) = &mut self.runaway {
                det.note_probe(ok);
            }
        }
    }

    /// PT1-r2: a watchdog-ordered kill must converge (the exit event
    /// owns the crash path). If it doesn't — lost event, recycled
    /// pid, unkillable D-state — re-SIGKILL a bounded number of times,
    /// then release the marker so detection resumes. The breaker
    /// streak was already recorded at the first kill.
    fn check_runaway_kill_stuck(&mut self, now: Instant) {
        let Some(mark) = self.runaway_kill else {
            return;
        };
        // Bounded by 2 monitor ticks — long enough for a real exit
        // event to beat it by a wide margin; 10s floor keeps tiny
        // test intervals honest.
        let limit = (self.monitor_interval * 2).max(Duration::from_secs(10));
        if now.duration_since(mark.since) < limit {
            return;
        }
        // Never signal a pid the kernel may have recycled: resend
        // only while the ACTIVE generation is still the exact (gen,
        // pid) the kill was ordered on.
        let same = self
            .active
            .as_ref()
            .is_some_and(|g| g.id == mark.gen && g.pid == mark.pid);
        self.runtime
            .stats
            .runaway_kill_stuck
            .fetch_add(1, Ordering::Relaxed);
        if !same || mark.resends >= RUNAWAY_KILL_MAX_RESENDS {
            tracing::error!(
                tenant = %self.tenant_id,
                gen = mark.gen,
                pid = mark.pid,
                resends = mark.resends,
                same,
                "runaway kill not converged; releasing watchdog marker, detection resumes"
            );
            self.runaway_kill = None;
            return;
        }
        tracing::error!(
            tenant = %self.tenant_id,
            gen = mark.gen,
            pid = mark.pid,
            resends = mark.resends,
            "runaway generation still live after SIGKILL; resending"
        );
        crate::launch::signal_process_group(mark.pid, libc::SIGKILL);
        if let Some(m) = &mut self.runaway_kill {
            m.resends += 1;
            m.since = now;
        }
    }

    /// #464: fire one bounded DO-usage probe off-actor (same model
    /// as `spawn_wu_probe` — `spawn_blocking` on a fixed timeout,
    /// result through `Ev::DoUsageResult`). `final_probe` marks the
    /// pre-SIGTERM fold of a draining generation.
    pub(super) fn spawn_do_usage_probe(
        &mut self,
        gen: u64,
        seq: u64,
        endpoint: WorkerEndpoint,
        final_probe: bool,
    ) {
        let tx = self.ev_tx.clone();
        let budget = self.probe_timeout;
        tokio::spawn(async move {
            let snapshot = match tokio::time::timeout(
                budget,
                tokio::task::spawn_blocking(move || {
                    crate::do_usage::do_usage_probe(&endpoint, budget)
                }),
            )
            .await
            {
                Ok(Ok(snapshot)) => snapshot,
                _ => None,
            };
            let _ = tx.try_send(Ev::DoUsageResult {
                gen,
                seq,
                snapshot,
                final_probe,
            });
        });
    }

    /// #464: a usage probe landed. Final probes fold into their
    /// draining generation and re-service draining so a deferred
    /// SIGTERM fires in the same turn; periodic polls fold into the
    /// active generation (or its draining successor — the tracker
    /// moved with it). A failed probe (`snapshot: None`) keeps
    /// last-known totals and is counted, never panicked on.
    pub(super) fn on_do_usage_result(
        &mut self,
        gen: u64,
        seq: u64,
        snapshot: Option<crate::do_usage::DoUsageSnapshot>,
        final_probe: bool,
    ) {
        if final_probe {
            let mut deltas: Option<BTreeMap<(String, String), crate::do_usage::DoUsageCounters>> =
                None;
            let found = self.draining.iter_mut().any(|g| {
                if g.id == gen && matches!(g.usage_final_probe, Some((s, _)) if s == seq) {
                    g.usage_final_probe = None;
                    g.usage_final_done = true;
                    if let Some(snapshot) = &snapshot {
                        deltas = Some(g.do_usage.fold(snapshot));
                    }
                    true
                } else {
                    false
                }
            });
            if snapshot.is_none() && found {
                crate::metrics::registry().inc(
                    "of_host_do_usage_probe_failures_total",
                    &[("tenant", &self.tenant_id), ("kind", "final")],
                    1.0,
                );
            }
            if let Some(deltas) = deltas {
                self.runtime.record_do_usage_deltas(&deltas);
            }
            self.service_draining(Instant::now());
            return;
        }
        let bound = matches!(
            self.do_usage_poll_in_flight,
            Some((g, s, _)) if g == gen && s == seq
        );
        if !bound {
            return; // stale poll (superseded or expired) — dropped
        }
        self.do_usage_poll_in_flight = None;
        let Some(snapshot) = &snapshot else {
            crate::metrics::registry().inc(
                "of_host_do_usage_probe_failures_total",
                &[("tenant", &self.tenant_id), ("kind", "poll")],
                1.0,
            );
            return;
        };
        let mut deltas: Option<BTreeMap<(String, String), crate::do_usage::DoUsageCounters>> = None;
        if let Some(active) = self.active.as_mut().filter(|g| g.id == gen) {
            deltas = Some(active.do_usage.fold(snapshot));
        } else if let Some(g) = self.draining.iter_mut().find(|g| g.id == gen) {
            // The generation entered draining while the poll was in
            // flight; its tracker moved with it, so the fold is the
            // same delta chain (the final fold will refetch anyway).
            deltas = Some(g.do_usage.fold(snapshot));
        }
        if let Some(deltas) = deltas {
            self.runtime.record_do_usage_deltas(&deltas);
        }
    }

    /// #464: periodic DO-usage poll of the ACTIVE generation —
    /// driven from `on_tick`, gated on the poll interval, one probe
    /// in flight at a time (an expired slot frees without a result:
    /// the stale result is dropped by seq). Generations without DO
    /// storage have no counters and are never polled.
    fn drive_do_usage_poll(&mut self, now: Instant) {
        if self.do_usage_poll_interval.is_zero() {
            return;
        }
        if let Some((_, _, sent)) = self.do_usage_poll_in_flight {
            // The spawn wrapper always answers within `probe_timeout`
            // unless its `try_send` was dropped on a full channel;
            // expire the slot so polling never wedges shut.
            let expiry = self.probe_timeout * 2 + Duration::from_secs(1);
            if now.duration_since(sent) >= expiry {
                self.do_usage_poll_in_flight = None;
            }
        }
        if self.do_usage_poll_in_flight.is_some() || now < self.next_do_usage_poll {
            return;
        }
        let Some(active) = &self.active else { return };
        if active.spec.do_storage.is_none() {
            return;
        }
        let Some(endpoint) = active.spec.waituntil_endpoint.clone() else {
            return;
        };
        let gen = active.id;
        self.do_usage_seq += 1;
        let seq = self.do_usage_seq;
        self.do_usage_poll_in_flight = Some((gen, seq, now));
        self.next_do_usage_poll = now + self.do_usage_poll_interval;
        self.spawn_do_usage_probe(gen, seq, endpoint, false);
    }

    pub(super) fn check_stopped(&mut self) {
        if self.state == TenantState::Draining
            && self.active.is_none()
            && self.draining.is_empty()
            && self.pending.is_none()
            // #409: the actor stays alive until an aborted child is
            // reaped and its leases fenced by the reap service —
            // Stopped would drop the actor (and fence from Drop)
            // while the child may still write.
            && self.dying_pending.is_empty()
            && self.preflight.is_none()
            && self.prewarm.is_none()
            && self.prepared_launch.is_none()
        {
            self.transit(Transition::Drained);
        }
    }

    pub(in crate::supervisor) fn next_wake(&self) -> Instant {
        let mut wake = Instant::now() + Duration::from_secs(3600);
        let mut consider = |t: Instant| {
            if t < wake {
                wake = t;
            }
        };
        consider(self.next_monitor);
        // Issue #401: while queued behind the host launch cap, poll
        // admission at a bounded cadence (the coordinator notify is
        // the fast path; this guarantees progress if it races).
        if self.launch_waiting {
            consider(Instant::now() + LAUNCH_ADMISSION_POLL);
        }
        // #464: the periodic DO-usage poll must wake the actor on
        // its own cadence (the monitor interval can be larger);
        // an in-flight poll's expiry wake frees a wedged slot.
        if !self.do_usage_poll_interval.is_zero()
            && self
                .active
                .as_ref()
                .is_some_and(|g| g.spec.waituntil_endpoint.is_some() && g.spec.do_storage.is_some())
        {
            consider(self.next_do_usage_poll);
        }
        if let Some((_, _, sent)) = self.do_usage_poll_in_flight {
            consider(sent + self.probe_timeout * 2 + Duration::from_secs(1));
        }
        // #409: poll the reap proof at the warm-watch cadence while
        // an aborted child is still dying (bounded by the reap
        // service's own timeout, so this never spins forever).
        if !self.dying_pending.is_empty() {
            consider(Instant::now() + WARM_WATCH_INTERVAL);
        }
        if let Some(cfg) = &self.s2z {
            if self.state == TenantState::Ready && self.hib.is_none() {
                consider(self.hib_next_eval);
            }
            if let Some(h) = &self.hib {
                consider(h.deadline);
                consider(Instant::now() + cfg.quiesce_poll);
            }
            if let Some(w) = &self.wake_run {
                consider(w.deadline);
            }
        }
        if let Some(t) = self.do_lease_wake {
            consider(t);
        }
        // Issue #422: wake at the snapshot flight's timeout so a
        // stuck flight is reported on time even when no other actor
        // deadline lands first (once — it is not reaped).
        if let Some(f) = self.do_snap_in_flight.as_ref().filter(|f| !f.stuck_warned) {
            consider(f.started_at + DO_SNAP_FLIGHT_TIMEOUT);
        }
        // Issue #1019: a due departing entry dispatches on the next
        // tick even when nothing else wakes the actor (fresh entries
        // from `final_snapshot_departing` are due NOW, so on_exited
        // is followed by an immediate service pass); a running
        // flight gets its stuck-report wake. Entries whose source
        // dir vanished (fail-closed latch) are excluded — waking
        // for them would busy-spin until an operator restores the
        // dir; the monitor tick still re-checks them.
        if let Some(f) = self
            .departing_snap_in_flight
            .as_ref()
            .filter(|f| !f.stuck_warned)
        {
            consider(f.started_at + DO_SNAP_FLIGHT_TIMEOUT);
        } else if self.departing_snap_in_flight.is_none() {
            let due = self
                .departing_snap_pending
                .values()
                .filter(|e| e.empty_ok || e.scope.class_dir.is_dir())
                .map(|e| e.next_retry_at)
                .min();
            if let Some(t) = due {
                consider(t);
            }
        }
        if let Some(t) = self.pre_deploy_wake() {
            consider(t);
        }
        if let Some(t) = self.degrade_probe_wake() {
            consider(t);
        }
        if let Some(t) = self.retry_at {
            consider(t);
        }
        if let Some(t) = self.cooldown_until {
            consider(t);
        }
        if let Some(ctx) = &self.prewarm {
            // L2: the episode's own deadline.
            consider(ctx.expires_at);
            // H2-r2: the parked warm generation is death-polled on
            // ticks — keep the period short so early-flip routes
            // never outlive the process for long.
            if ctx.warm.is_some() {
                consider(Instant::now() + WARM_WATCH_INTERVAL);
            }
        }
        for gen in &self.draining {
            // A SIGKILLed gen has nothing left to time: service_draining
            // skips it and only the exit watcher's event reaps it. Its
            // deadline / sigterm+grace are already in the past, so
            // considering them would busy-spin the actor until reap.
            if gen.killed {
                continue;
            }
            consider(gen.deadline);
            // #464: a deferred SIGTERM waits on the final usage
            // probe — wake at its timeout so the drain resolves to
            // SIGTERM (last-known totals) instead of hanging.
            if let Some((_, sent)) = gen.usage_final_probe {
                consider(sent + self.probe_timeout);
            }
            match gen.sigterm_at {
                Some(t) => consider(t + self.kill_grace),
                None => {
                    // #407: same all-slot idle accounting as
                    // `service_draining` — a cron/queue/workflow-busy
                    // gen must not spin this wake immediate.
                    let idle = Self::draining_idle(gen);
                    if !idle {
                        continue;
                    }
                    // MIG-12-r2: the bound that applies to THIS
                    // generation — do_switch drains use the smaller
                    // do-switch budget (`0` disables → immediate wake).
                    let wu_grace = self.effective_wu_grace(gen);
                    if gen.waituntil.is_none() || wu_grace.is_zero() {
                        // MIG-11: an idle unsignalled draining
                        // generation must not wait for the monitor
                        // tick — `enter_draining` signals it in the
                        // same turn, and this wake is the backstop for
                        // any path that reaches service_draining late
                        // (e.g. a slot's last guard released without a
                        // 1→0 transition observed).
                        consider(Instant::now());
                    } else {
                        // MIG-12: the waitUntil wait is bounded — wake
                        // for the next scheduled probe, the in-flight
                        // probe's timeout, and the grace deadline. An
                        // immediate `now` here would busy-spin until a
                        // verdict lands.
                        let idle_since = gen.wu_idle_since.unwrap_or_else(Instant::now);
                        consider(idle_since + wu_grace);
                        consider(gen.wu_next_at);
                        if let Some((_, sent)) = gen.wu_probe {
                            consider(sent + self.probe_timeout);
                        }
                    }
                }
            }
        }
        wake
    }
}
