//! Pre-launch config preflight, failure attribution, and worker exclusion.

use super::*;

impl Actor {
    /// W1-r2: whether `attempt` still needs the `workerd test` gate —
    /// only serialized capnp configs, and only once per content digest
    /// (a passing digest never re-runs: serialized re-entry and retry
    /// re-assembly render identical bytes ⇒ identical verdict).
    fn preflight_needed(&self, spec: &TenantLaunchSpec) -> bool {
        if spec.config_path.file_name().and_then(|n| n.to_str()) != Some("config.capnp") {
            return false;
        }
        self.preflight_ok_digest.as_deref() != Some(spec.config_digest.as_str())
    }

    /// Build the loopback-addressed twin config the check actually
    /// runs — `workerd test` BINDS declared sockets, so the probe uses
    /// the isolated variant (same dir ⇒ same embeds) and never
    /// collides with the live generation's `unix:` sockets.
    ///
    /// The check child runs as the tenant uid under isolation (same as
    /// the live launch), so the scratch disk dirs and the twin config
    /// get the same ownership handoff as the assembled generation dir
    /// (already chowned by assemble, before this runs); the
    /// secret-bearing twin lands 0600 via the shared atomic writer.
    fn preflight_prep(spec: &TenantLaunchSpec) -> Result<PathBuf, String> {
        let text =
            std::fs::read_to_string(&spec.config_path).map_err(|e| format!("config read: {e}"))?;
        let scratch = spec.work_dir.join("preflight-disks");
        std::fs::create_dir_all(&scratch).map_err(|e| format!("preflight dir: {e}"))?;
        let twin = spec.work_dir.join("config.preflight.capnp");
        let isolated = of_config::check::isolated_variant(&text, &scratch)
            .map_err(|e| format!("preflight config: {e}"))?;
        crate::assemble::chown_gen_dir(&scratch, spec.isolation)
            .map_err(|e| format!("preflight dir: {e}"))?;
        if let Ok(entries) = std::fs::read_dir(&scratch) {
            for e in entries.flatten() {
                if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    crate::assemble::chown_gen_dir(&e.path(), spec.isolation)
                        .map_err(|e| format!("preflight dir: {e}"))?;
                }
            }
        }
        of_securefs::atomic_write_ephemeral(&twin, isolated.as_bytes(), 0o600)
            .map_err(|e| format!("preflight config: {e}"))?;
        crate::assemble::chown_isolated(&twin, spec.isolation)
            .map_err(|e| format!("preflight config: {e}"))?;
        Ok(twin)
    }

    /// Whether the host runs with per-tenant isolation (the
    /// assembler's policy) — the preflight fails closed when it does
    /// and a spec carries no tenant identity.
    fn isolation_required(&self) -> bool {
        self.deps
            .assembler
            .as_ref()
            .is_some_and(|a| a.isolation_required())
    }

    /// MIG-9: run the bounded config preflight OFF the actor thread
    /// when the digest needs it, else proceed straight to launch. The
    /// verdict arrives as [`Ev::PreflightDone`] — while it is in flight
    /// the actor still services cmds/evs, so Apply/Stop/Undeploy and
    /// sibling tenants are never pinned behind one `workerd test`.
    ///
    /// Failure handling is identical to the old synchronous loop:
    /// attribute the detail, try one bounded exclusion step, and either
    /// recurse on the reduced attempt or take the classic failure path.
    pub(super) fn preflight_or_launch(
        &mut self,
        attempt: Box<TenantLaunchSpec>,
        desired: Box<TenantLaunchSpec>,
    ) {
        if !self.preflight_needed(&attempt) {
            self.launch_after_preflight(attempt, &desired);
            return;
        }
        match Self::preflight_prep(&attempt) {
            Ok(twin) => self.spawn_preflight(attempt, desired, twin),
            Err(detail) => {
                self.record_attribution(&detail);
                match self.exclusion_step(&desired, &detail) {
                    Ok(next) => self.preflight_or_launch(next, desired),
                    Err(failure) => self.on_launch_failed(failure),
                }
            }
        }
    }

    /// MIG-9: dispatch the check onto the blocking pool and forward the
    /// typed verdict through `ev_tx`. The inner check owns admission +
    /// exec deadlines AND the child's process-group kill/reap; the
    /// outer `tokio::time::timeout` only guards a wedged blocking task
    /// (pool starvation, unkillable sleep), flipping `cancel` so even
    /// that path kills the group instead of detaching it.
    fn spawn_preflight(
        &mut self,
        attempt: Box<TenantLaunchSpec>,
        desired: Box<TenantLaunchSpec>,
        twin: PathBuf,
    ) {
        self.preflight_seq += 1;
        let seq = self.preflight_seq;
        let cancel = Arc::new(AtomicBool::new(false));
        let binary = attempt.binary.clone();
        let external_addrs = attempt.external_addrs.clone();
        let extra_args = attempt.extra_args.clone();
        let needles: Vec<String> = attempt
            .env
            .values()
            .map(|v| v.expose().to_string())
            .chain(attempt.base_env.values().cloned())
            .collect();
        let isolation = preflight_isolation(&attempt, self.isolation_required());
        let timeout = self.preflight_timeout;
        self.preflight = Some(PreflightCtx {
            seq,
            attempt,
            desired,
            cancel: cancel.clone(),
        });
        let ev_tx = self.ev_tx.clone();
        let r = crate::metrics::registry();
        r.add("of_host_preflight_checks_in_flight", &[], 1.0);
        tokio::spawn(async move {
            let t0 = Instant::now();
            let cancel_in_check = cancel.clone();
            let join = tokio::task::spawn_blocking(move || {
                preflight_workerd_cancellable(
                    &binary,
                    &twin,
                    &external_addrs,
                    &extra_args,
                    needles.into_iter(),
                    &isolation,
                    timeout,
                    cancel_in_check,
                )
            });
            // Outer bound = inner budget + slack — the inner check owns
            // the admission + exec deadlines, so a timeout here means
            // the blocking task itself is wedged. spawn_blocking cannot
            // be aborted once running: flip `cancel` and let the check
            // kill + reap the group, then drop the (detached) handle.
            let result = match tokio::time::timeout(timeout + Duration::from_secs(10), join).await {
                Ok(Ok(res)) => res,
                Ok(Err(e)) => Err(of_config::check::CheckFailure {
                    kind: of_config::check::CheckKind::Rejected,
                    detail: format!("preflight task join: {e}"),
                }),
                Err(_) => {
                    cancel.store(true, Ordering::SeqCst);
                    Err(of_config::check::CheckFailure {
                        kind: of_config::check::CheckKind::Timeout,
                        detail: "preflight wedged past actor-side bound".into(),
                    })
                }
            };
            let elapsed = t0.elapsed();
            let r = crate::metrics::registry();
            r.add("of_host_preflight_checks_in_flight", &[], -1.0);
            r.observe(
                "of_host_preflight_check_seconds",
                &[],
                elapsed.as_secs_f64(),
            );
            let outcome = match &result {
                Ok(()) => "ok",
                Err(f) => match f.kind {
                    of_config::check::CheckKind::Rejected => "rejected",
                    of_config::check::CheckKind::Timeout => "timeout",
                    of_config::check::CheckKind::AdmissionTimeout => "admission-timeout",
                    of_config::check::CheckKind::Cancelled => "cancelled",
                },
            };
            r.inc(
                "of_host_preflight_checks_total",
                &[("outcome", outcome)],
                1.0,
            );
            let _ = ev_tx
                .send(Ev::PreflightDone {
                    seq,
                    result,
                    elapsed_ms: elapsed.as_millis() as u64,
                })
                .await;
        });
    }

    /// MIG-9: land the off-actor verdict. `seq` must match the
    /// registered ctx — a superseded or actor-cancelled check is
    /// abandoned without touching launch state. The desired that
    /// produced `ctx.attempt` must still BE the desired (the
    /// Crashed/CircuitOpen Apply path can swap `desired_spec` without
    /// aborting an in-flight preflight; a stale verdict restarts
    /// against the current desired instead of launching old bytes).
    pub(super) fn on_preflight_done(
        &mut self,
        seq: u64,
        result: Result<(), of_config::check::CheckFailure>,
        elapsed_ms: u64,
    ) {
        match self.preflight.as_ref() {
            Some(c) if c.seq == seq => {}
            _ => return,
        }
        let ctx = self.preflight.take().expect("ctx checked above");
        if !self
            .desired_spec
            .as_ref()
            .is_some_and(|d| d.config_digest == ctx.desired.config_digest)
        {
            self.start_pending_launch(false);
            return;
        }
        match result {
            Ok(()) => {
                tracing::info!(
                    tenant = %self.tenant_id,
                    digest = %ctx.attempt.config_digest,
                    elapsed_ms,
                    "preflight: config loads"
                );
                self.preflight_ok_digest = Some(ctx.attempt.config_digest.clone());
                self.launch_after_preflight(ctx.attempt, &ctx.desired);
            }
            Err(f) if f.kind == of_config::check::CheckKind::Cancelled => {
                // Actor-side abort (stop/supersede): the process group
                // is already dead — restart cleanly against the current
                // desired; never report a config verdict.
                self.start_pending_launch(false);
            }
            Err(f) => {
                tracing::warn!(
                    tenant = %self.tenant_id,
                    digest = %ctx.attempt.config_digest,
                    detail = %f.detail,
                    elapsed_ms,
                    "preflight: config rejected (old generation keeps serving, no drain)"
                );
                self.record_attribution(&f.detail);
                match self.exclusion_step(&ctx.desired, &f.detail) {
                    Ok(next) => self.preflight_or_launch(next, ctx.desired),
                    Err(failure) => self.on_launch_failed(failure),
                }
            }
        }
    }

    /// MIG-4: stderr `service worker-<id>` attribution for the
    /// current desired — validated ids only (charset + membership in
    /// the desired tenant). Stored on the runtime so readyz can name
    /// the blamed workers in `tenant_failures`. Parse result is
    /// untrusted input: it only ever labels THIS tenant's own workers.
    pub(super) fn record_attribution(&mut self, detail: &str) {
        let Some(tenant) = self
            .desired_spec
            .as_ref()
            .and_then(|s| s.relaunch.as_ref().map(|rl| &rl.tenant))
        else {
            return;
        };
        let mut added = false;
        for id in crate::exclusion::parse_failed_services(detail) {
            if tenant.workers.iter().any(|w| w.worker_id == id) && self.attributed.insert(id) {
                added = true;
            }
        }
        if added {
            self.runtime
                .set_attributed_workers(self.attributed.iter().cloned().collect());
        }
    }

    /// One exclusion iteration: attribute the failure, gate the
    /// candidate(s) on [`crate::exclusion::exclusion_verdict`], and
    /// reassemble the reduced spec. `Err(SpawnFailure)` = give up —
    /// the caller records the launch failure normally.
    fn exclusion_step(
        &mut self,
        desired: &TenantLaunchSpec,
        detail: &str,
    ) -> Result<Box<TenantLaunchSpec>, SpawnFailure> {
        let give_up = |reason: &'static str| -> SpawnFailure {
            SpawnFailure {
                reason,
                detail: Some(detail.to_string()),
            }
        };
        let Some(rl) = desired.relaunch.clone() else {
            // No reassembly context (hand-built spec / unit tests) —
            // exclusion is impossible; classic failure path.
            return Err(give_up("config-load"));
        };
        if self.deps.assembler.is_none() {
            return Err(give_up("config-load"));
        }
        let mut added = false;
        for id in crate::exclusion::parse_failed_services(detail) {
            if self.excluded.contains(&id) {
                continue;
            }
            match crate::exclusion::exclusion_verdict(&rl.tenant, &id, &self.excluded) {
                Ok(()) => {
                    crate::metrics::registry().inc(
                        "of_host_generation_exclusions_total",
                        &[("tenant", &self.tenant_id)],
                        1.0,
                    );
                    tracing::warn!(
                        tenant = %self.tenant_id,
                        worker = %id,
                        "config-load attributed to worker; rebuilding generation without it (MIG-4)"
                    );
                    self.excluded.insert(id);
                    added = true;
                }
                Err(why) => {
                    crate::metrics::registry().inc(
                        "of_host_generation_exclusion_ineligible_total",
                        &[("tenant", &self.tenant_id), ("reason", why.code())],
                        1.0,
                    );
                    tracing::warn!(
                        tenant = %self.tenant_id,
                        worker = %id,
                        reason = why.code(),
                        "worker not excludable; keeping whole-tenant failure path"
                    );
                }
            }
        }
        if !added {
            return Err(give_up("config-load"));
        }
        self.assemble_excluded(desired).map_err(|why| SpawnFailure {
            reason: "assemble",
            detail: Some(format!("{why}; original config-load stderr: {detail}")),
        })
    }

    /// Reassemble `desired` minus `self.excluded` — the reduced spec
    /// keeps the FULL `relaunch` context (`self.excluded` is the
    /// single filter applied at every rebuild) and gets the desired
    /// `config_digest` stamped AFTER a successful preflight.
    /// `Err` carries the operator-facing reason the reduced generation
    /// could not be built — it surfaces as the tenant failure detail,
    /// where a bare `assemble` token tells nobody anything.
    pub(super) fn assemble_excluded(
        &mut self,
        desired: &TenantLaunchSpec,
    ) -> Result<Box<TenantLaunchSpec>, String> {
        let Some(asm) = self.deps.assembler.clone() else {
            return Err("no assembler configured".to_string());
        };
        let Some(rl) = desired.relaunch.clone() else {
            return Err("launch spec carries no relaunch context".to_string());
        };
        let Some(tenant) = crate::exclusion::filtered_tenant(&rl.tenant, &self.excluded) else {
            return Err("every worker was excluded as a config-load failure".to_string());
        };
        let gen = self.deps.gen_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let degraded = &self.degraded_do;
        match memory::off_worker(|| {
            memory::assemble_without(asm.as_ref(), &tenant, rl.revision, gen, degraded)
        }) {
            Ok(mut spec) => {
                spec.relaunch = desired.relaunch.clone();
                Ok(Box::new(spec))
            }
            Err(error) => {
                tracing::warn!(
                    tenant = %self.tenant_id,
                    %error,
                    "exclusion reassembly failed"
                );
                Err(error.to_string())
            }
        }
    }
}
