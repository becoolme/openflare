//! Prewarm of the next generation and its early routes.

use super::*;

impl Actor {
    /// MIG-13: spawn the incoming generation NOW — on the prewarm
    /// twin config (every `disk` service at scratch, `of-switch`
    /// marker stripped) under `--watch` — while the old generation
    /// keeps serving. `Ev::PrewarmDone` re-drives the launch. Any
    /// prep failure degrades to the classic serialized launch:
    /// prewarm is an optimization, never a correctness dependency.
    pub(in crate::supervisor) fn start_prewarm(
        &mut self,
        attempt: &TenantLaunchSpec,
        desired: &TenantLaunchSpec,
    ) -> Result<(), String> {
        if attempt.config_path.file_name().and_then(|n| n.to_str()) != Some("config.capnp") {
            return Err("non-assembled spec".into());
        }
        // L3: the optional admission hook may refuse the second
        // process — prewarm is an optimization, never a dependency.
        if let Some(adm) = &self.deps.prewarm_admission {
            if !adm.admit_prewarm(attempt) {
                return Err("prewarm admission refused".into());
            }
        }
        let files = crate::prewarm::PrewarmFiles::new(&attempt.work_dir);
        let cold_workers = crate::cold_start::workers_without_warm_generation(
            self.active.as_ref().map(|g| &g.spec.worker_endpoints),
            &attempt.worker_endpoints,
        );
        let mut spec = attempt.clone();
        // In standby workerd itself leaves the DO storage alone until
        // it is activated, so the process runs the final config as is.
        let standby = self.do_standby && attempt.do_storage.is_some();
        if standby {
            spec.extra_args.push("--do-standby".to_string());
        } else {
            standby::write_prewarm_twin(attempt, &files)?;
            spec.config_path = files.live_binary.clone();
            spec.extra_args
                .extend(["--watch".into(), "--binary".into(), files.env_file_arg()]);
        }
        self.seq += 1;
        let seq = self.seq;
        let ev_tx = self.ev_tx.clone();
        let launcher = self.deps.launcher.clone();
        let probe = (self.deps.probe_factory)();
        let ready_timeout = self.ready_timeout;
        let probe_timeout = self.probe_timeout;
        let kill_grace = self.kill_grace;
        let work_dir = spec.work_dir.clone();
        let compile_files = files.clone();
        let child_pid = Arc::new(AtomicU32::new(0));
        let task_pid = child_pid.clone();
        let task = tokio::spawn(async move {
            // A standby process starts on the final text config.
            let compiled = if standby {
                Ok(())
            } else {
                crate::prewarm::compile_for_launch(&spec, &compile_files).await
            };
            let result = match compiled {
                Ok(()) => {
                    launch_one(
                        seq,
                        Box::new(spec),
                        launcher,
                        probe,
                        ready_timeout,
                        probe_timeout,
                        kill_grace,
                        task_pid,
                    )
                    .await
                }
                Err(error) => Err(SpawnFailure {
                    reason: "prewarm-compile",
                    detail: Some(error),
                }),
            };
            let _ = ev_tx.send(Ev::PrewarmDone { seq, result }).await;
        });
        self.prewarm = Some(PrewarmCtx {
            seq,
            attempt: Box::new(attempt.clone()),
            desired: Box::new(desired.clone()),
            task: Some(task),
            warm: None,
            cold_workers,
            standby,
            files,
            work_dir,
            child_pid,
            started_at: Instant::now(),
            expires_at: Instant::now() + self.prewarm_ttl,
        });
        Ok(())
    }

    /// MIG-13: the prewarmed generation's spawn+ready verdict landed.
    /// Success arms the warm generation and re-drives the serialized
    /// switch — the gate/drain begins only now. Failure aborts the
    /// switch WITHOUT touching the old generation: requests were
    /// never held and the old writer still serves — strictly safer
    /// than the classic path, which learned the same verdict only
    /// after the old generation was dead.
    pub(super) fn on_prewarm_done(&mut self, seq: u64, result: Result<PendingGen, SpawnFailure>) {
        if !self.prewarm.as_ref().is_some_and(|c| c.seq == seq) {
            // Stale/superseded attempt — a late Ok gen dies on its
            // own kill-on-drop guard; a live newer ctx is untouched.
            return;
        }
        let mut ctx = self.prewarm.take().expect("seq checked above");
        ctx.task = None;
        let elapsed = ctx.started_at.elapsed().as_secs_f64();
        crate::metrics::registry().observe(
            "of_host_prewarm_seconds",
            &[("tenant", &self.tenant_id)],
            elapsed,
        );
        match result {
            Ok(gen) => {
                crate::metrics::registry().inc(
                    "of_host_prewarm_total",
                    &[("tenant", &self.tenant_id), ("outcome", "ok")],
                    1.0,
                );
                // Module-warm fan-out: one aggregate waitUntil probe
                // compiles every wrapped worker's module graph inside
                // the warm process — DO classes included — without
                // running tenant fetch handlers or touching storage.
                // Best effort: a miss only moves compile cost back
                // onto the first real request.
                if let Some(endpoint) = gen.spec.waituntil_endpoint.clone() {
                    let tenant = self.tenant_id.clone();
                    let budget = self.probe_timeout;
                    tokio::spawn(async move {
                        let hit = tokio::task::spawn_blocking(move || {
                            wu_pending_probe(&endpoint, budget)
                        })
                        .await
                        .ok()
                        .flatten();
                        crate::metrics::registry().inc(
                            "of_host_prewarm_warmup_total",
                            &[
                                ("tenant", &tenant),
                                ("outcome", if hit.is_some() { "ok" } else { "failed" }),
                            ],
                            1.0,
                        );
                    });
                }
                let early = self.prewarm_early_maps(&gen);
                let swap_needed = ctx.attempt.do_storage.is_some();
                let attempt = ctx.attempt.clone();
                let desired = ctx.desired.clone();
                ctx.warm = Some(WarmGen {
                    swap_needed,
                    standby: ctx.standby,
                    gen,
                    early,
                    warmed_at: Instant::now(),
                });
                self.prewarm = Some(ctx);
                self.launch_after_preflight(attempt, &desired);
            }
            Err(failure) => {
                crate::metrics::registry().inc(
                    "of_host_prewarm_total",
                    &[("tenant", &self.tenant_id), ("outcome", "failed")],
                    1.0,
                );
                tracing::warn!(
                    tenant = %self.tenant_id,
                    reason = failure.reason,
                    detail = ?failure.detail,
                    "do switch prewarm failed; old generation keeps serving"
                );
                // MIG-13-r3: a failed prewarm episode burns the flag —
                // the same desired's retries take the serialized path
                // end-to-end instead of re-warming every attempt — and
                // its spent gen dir is retired deterministically.
                self.prewarm_burned = true;
                if failure.reason == "prewarm-compile" {
                    // Compilation is only optimization prep; the serialized
                    // launch never uses those artifacts, so do not charge a
                    // switch failure and backoff first. The fallback REUSES
                    // this dir — scrub only the compile-only additions.
                    crate::prewarm::scrub_compile_only_episode(&ctx.work_dir);
                    let attempt = ctx.attempt.clone();
                    let desired = ctx.desired.clone();
                    self.launch_after_preflight(attempt, &desired);
                    return;
                }
                self.retire_prewarm_dir(&ctx.work_dir);
                // M1-r2: ONE failure path — the classic switch-failure
                // handler owns attribution, the worker-exclusion step,
                // the switch-fail streak/latch, and the active=None
                // circuit accounting. A bespoke path here skipped
                // exclusion of a bad worker and reported inconsistent
                // state when the active generation had already exited.
                self.on_launch_failed(failure);
            }
        }
    }

    /// MIG-13: route sets for workers that cannot reach DO storage
    /// through the binding graph. They flip to the warm generation at
    /// gate-begin — the old writer still drains — and join the hold
    /// set only for the reload itself, which tears in-flight service
    /// instances down.
    fn prewarm_early_maps(&self, gen: &PendingGen) -> EarlyFlip {
        let Some(relaunch) = gen.spec.relaunch.as_ref() else {
            return EarlyFlip::default();
        };
        let tainted = do_tainted_workers(&relaunch.tenant);
        let notify = self.runtime.drain_notify.clone();
        let mk = |eps: &BTreeMap<String, WorkerEndpoint>| {
            Arc::new(
                eps.iter()
                    .filter(|(id, _)| !tainted.contains(id.as_str()))
                    .map(|(id, ep)| {
                        (
                            id.clone(),
                            Arc::new(EndpointSlot {
                                endpoint: ep.clone(),
                                regular_in_flight: AtomicUsize::new(0),
                                upgraded_in_flight: AtomicUsize::new(0),
                                upgraded_close: Arc::new(UpgradedCloseSignal::new()),
                                closed: AtomicBool::new(false),
                                drain_notify: notify.clone(),
                            }),
                        )
                    })
                    .collect::<BTreeMap<_, _>>(),
            )
        };
        EarlyFlip {
            routing: mk(&gen.endpoints),
            qconsumer: mk(&gen.qconsumer_endpoints),
            wfops: mk(&gen.wfops_endpoints),
            cron: mk(&gen.cron_endpoints),
            wfop_tokens: gen
                .spec
                .wfop_tokens
                .iter()
                .filter(|(id, _)| !tainted.contains(id.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }

    /// MIG-13-r3: the ONE teardown for every path that abandons a
    /// prewarmed generation — ttl expiry, parked-warm death,
    /// `abort_pending`, a failed swap and a failed `!swap_needed`
    /// install all land here instead of re-implementing the route
    /// cleanup. Semantics mirror `warm_dead`/the old `abort_pending`
    /// inline block: with a live generation the published maps belong
    /// to it and stay (the old generation keeps serving); with none,
    /// the only maps that can be live are early-flip slots (or a dead
    /// generation's stale map), so
    ///   - `serving` drops FIRST — no resolver may observe
    ///     "serving + empty map" (the false-404 window),
    ///   - every published slot is CLOSED — a resolver that already
    ///     holds its `Arc` can no longer acquire, so nothing new lands
    ///     on a killed socket,
    ///   - the maps empty and the gate releases held requests into the
    ///     typed `NoServing` surface (fail closed: with the switch
    ///     aborted there is nothing left to hold for — the serialized
    ///     fallback still runs, but worst-case drain+relaunch far
    ///     exceeds a request's hold budget, so requests get the
    ///     retryable 503 now instead of burning it).
    pub(super) fn revoke_early_routes(&mut self, outcome: &'static str) {
        if self.active.is_some() {
            return;
        }
        self.runtime.set_serving(false);
        for map in [
            &self.runtime.routing,
            &self.runtime.qconsumer_routing,
            &self.runtime.wfops_routing,
            &self.runtime.cron_routing,
        ] {
            for slot in map.load().values() {
                slot.close();
            }
            map.store(Arc::new(BTreeMap::new()));
        }
        self.runtime
            .wfop_token_routing
            .store(Arc::new(BTreeMap::new()));
        self.end_switch_window(outcome);
    }

    /// MIG-13-r3: deterministic cleanup for an abandoned prewarm
    /// episode's gen dir — called AFTER the warm process is dead or
    /// SIGKILLed. An unreferenced dir is removed outright (the retry
    /// reassembles a FRESH `gen-<n>` dir rather than reusing the warm
    /// one's leftover sockets/scratch — the r2 reuse could hit stale
    /// `*.sock` files and EADDRINUSE, or lose the dir to
    /// `sweep_gen_dirs` mid-respawn). A dir the no-assembler retry
    /// will reuse keeps its spec files — only the episode's own
    /// artifacts (twin/live/preflight configs, scratch disks, stale
    /// socket files) are stripped so the next spawn binds clean.
    pub(super) fn retire_prewarm_dir(&self, dir: &std::path::Path) {
        if !self.dir_referenced(dir) {
            let _ = std::fs::remove_dir_all(dir);
            return;
        }
        crate::prewarm::scrub_compile_only_episode(dir);
        let _ = std::fs::remove_dir_all(dir.join("preflight-disks"));
        let _ = std::fs::remove_file(dir.join("config.preflight.capnp"));
        if let Ok(entries) = std::fs::read_dir(dir.join("sock")) {
            for e in entries.flatten() {
                if e.file_name().to_str().is_some_and(|n| n.ends_with(".sock")) {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
    }
}
