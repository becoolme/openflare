//! Off-actor generation spawning: preflight, launch, prewarm swap finalize, and exit watching.

use super::*;

/// Why a launch attempt failed — a stable reason token for metrics.
#[derive(Debug)]
pub struct SpawnFailure {
    /// `launch`, `timeout`, `exited`, `control`, `unexpected_socket`,
    /// `endpoint_mismatch`, `io`, `swap-io`, `swap-preclear`,
    /// `swap-child-exit`, `warm-exited`, `assemble`, `spawn`,
    /// `prewarm-compile`, `ready-timeout`, `config-load`, `unexpected_port`.
    pub reason: &'static str,
    /// T25/L16: bounded sanitized tail of the child's stderr (already
    /// secret-redacted at capture — safe for logs + status surface).
    pub detail: Option<String>,
}

impl SpawnFailure {
    fn launch(_: &LaunchError) -> Self {
        Self {
            reason: "launch",
            detail: None,
        }
    }

    pub(super) fn ready(e: &ReadyError) -> Self {
        Self {
            reason: e.reason(),
            detail: None,
        }
    }

    /// Attach the bounded sanitized stderr tail.
    fn with_detail(mut self, detail: Option<String>) -> Self {
        self.detail = detail.filter(|d| !d.is_empty());
        self
    }
}

/// Wait for a child exit and report it — one task per installed
/// generation. `kill_on_drop` on the child means aborting this watcher
/// still SIGKILLs and reaps via the orphan collector.
pub(super) fn spawn_exit_watcher(
    id: u64,
    mut child: crate::launch::GroupChild,
    ev_tx: mpsc::Sender<Ev>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let status = child.inner.wait().await;
        let success = status.as_ref().is_ok_and(|s| s.success());
        if !success {
            // Also the reason a DO switch falls back to the full check.
            tracing::warn!(gen = id, ?status, "generation exited with a failure status");
        }
        let _ = ev_tx.send(Ev::Exited { id, success }).await;
    })
}

/// One launch attempt: spawn, wait ready, return the pending generation
/// or terminate the child and report the failure.
/// W1-r2/P0-2: bounded `workerd test <config>` load check — the
/// verdict lives in [`of_config::check`] (ONE classifier shared with
/// of-local's deploy-time check); this shell supplies the spec's
/// argv shape and secret needles.
/// Non-cancellable wrapper kept for unit tests — the launch path
/// uses `preflight_workerd_cancellable` (MIG-9).
#[allow(dead_code)]
pub(super) fn preflight_workerd<I: Iterator<Item = String>>(
    binary: &Path,
    config: &Path,
    external_addrs: &[of_config::ExternalAddr],
    extra_args: &[String],
    needles: I,
    timeout: Duration,
) -> Result<(), of_config::check::CheckFailure> {
    of_config::check::check_workerd_loads_bounded(
        binary,
        config,
        external_addrs,
        extra_args,
        &needles.collect::<Vec<_>>(),
        &of_config::check::CheckIsolation::default(),
        timeout,
    )
}

/// MIG-9: cancellable variant used by [`Actor::spawn_preflight`]'s
/// spawn_blocking task — identical check, plus the actor's cancel
/// flag. When it flips (stop/supersede), the check group-kills and
/// reaps the child inside one wait tick; `CheckKind::Cancelled` is
/// never a config verdict. `isolation` carries the live launch's
/// tenant identity + environment allowlist.
#[allow(clippy::too_many_arguments)]
pub(super) fn preflight_workerd_cancellable<I: Iterator<Item = String>>(
    binary: &Path,
    config: &Path,
    external_addrs: &[of_config::ExternalAddr],
    extra_args: &[String],
    needles: I,
    isolation: &of_config::check::CheckIsolation,
    timeout: Duration,
    cancel: Arc<AtomicBool>,
) -> Result<(), of_config::check::CheckFailure> {
    of_config::check::check_workerd_loads_cancellable(
        binary,
        config,
        external_addrs,
        extra_args,
        &needles.collect::<Vec<_>>(),
        isolation,
        timeout,
        cancel,
    )
}

/// The check child's isolation for `spec` — exactly what the live
/// launcher applies: the spec's tenant identity and its environment
/// allowlist (`base_env` + `env`). `required` is the host's isolation
/// policy: with it on, a spec without an identity fails the check
/// closed instead of running it with host credentials.
pub(super) fn preflight_isolation(
    spec: &TenantLaunchSpec,
    required: bool,
) -> of_config::check::CheckIsolation {
    of_config::check::CheckIsolation {
        required,
        identity: spec.isolation,
        rlimits: spec.limits.rlimits,
        env: Some(
            spec.base_env
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .chain(
                    spec.env
                        .iter()
                        .map(|(k, v)| (k.clone(), v.expose().to_string())),
                )
                .collect(),
        ),
    }
}

pub(super) async fn launch_one(
    _seq: u64,
    spec: Box<TenantLaunchSpec>,
    launcher: Arc<dyn WorkerdLauncher>,
    mut probe: Box<dyn ControlEventParser>,
    ready_timeout: Duration,
    probe_timeout: Duration,
    kill_grace: Duration,
    child_pid: Arc<AtomicU32>,
) -> Result<PendingGen, SpawnFailure> {
    // T34f2/R1: NO orphan reaping here — at launch time a live
    // previous generation has the exact orphan shape (pidfile +
    // alive + cmdline match) and MUST keep serving through a
    // switch. Reaping runs once at of-host startup instead, when
    // this process provably owns no children.
    // T25/L15: drop stale sockets left by a crashed predecessor
    // BEFORE spawning — a socket file at our bind path makes the new
    // workerd fail with EADDRINUSE. Only socket files inside this
    // generation's own sock dir are touched; symlinks are never
    // followed and foreign file types are left alone.
    clean_stale_sockets(&spec.work_dir.join("sock"));
    let mut live = launcher
        .launch(&spec)
        .await
        .map_err(|e| SpawnFailure::launch(&e))?;
    // #409: publish the pid before the first await after spawn, so
    // an aborted attempt's dying entry can prove the reap by pid
    // (abort delivery can only land at an await point — never
    // between the spawn returning and this store).
    child_pid.store(live.pid, Ordering::SeqCst);
    let endpoints = match launch_until_ready(
        &mut live,
        &spec,
        &mut *probe,
        ready_timeout,
        probe_timeout,
        kill_grace,
    )
    .await
    {
        Ok(endpoints) => endpoints,
        Err(error) => {
            // T25/L16: surface the sanitized stderr tail — the only
            // place a real workerd's "why" is recorded.
            let detail = live
                .log_stats
                .stderr_tail
                .as_ref()
                .map(|t| t.tail_lines(crate::launch::LOG_TAIL_LINES));
            return Err(SpawnFailure::ready(&error).with_detail(detail));
        }
    };
    Ok(PendingGen {
        spec,
        pid: live.pid,
        child: crate::launch::GroupChild::wrap(live.child, live.pid),
        control: live.control,
        endpoints: endpoints.ingress,
        qconsumer_endpoints: endpoints.qconsumer,
        wfops_endpoints: endpoints.wfops,
        cron_endpoints: endpoints.cron,
        leases: Vec::new(),
        do_usage: Default::default(),
    })
}

/// MIG-13: finish a prewarmed generation — install the precompiled
/// final config, trigger the watched reload, wait for the `of-switch`
/// marker listen event (the reload's applied signal), then re-probe
/// every endpoint before handing the generation to install. Fail-closed:
/// a reload that never applies (crash, control EOF, deadline) is a
/// launch failure — the gate releases held requests into
/// `NoServing`, the retry path respawns, and the warm process dies
/// on its own kill guard.
pub(super) async fn swap_finalize(
    warm: WarmGen,
    files: crate::prewarm::PrewarmFiles,
    early_slots: Vec<Arc<EndpointSlot>>,
    ready_timeout: Duration,
    probe_timeout: Duration,
    kill_grace: Duration,
    wu_grace: Duration,
    tenant: String,
) -> Result<PendingGen, SpawnFailure> {
    use tokio::io::AsyncReadExt;
    let WarmGen {
        mut gen,
        swap_needed,
        standby,
        ..
    } = warm;
    if !swap_needed {
        // No DO storage in the new spec — the warm process already
        // runs the final config. H2-r2: it may have died while parked
        // (no exit watcher covers the parked window — the actor's
        // tick poll is the backstop, not the proof), so install only
        // after every endpoint re-probes; a dead warm process fails
        // closed exactly like a fresh spawn that never readied.
        for map in [
            &gen.endpoints,
            &gen.qconsumer_endpoints,
            &gen.wfops_endpoints,
            &gen.cron_endpoints,
        ] {
            if let Err(e) = crate::ready::probe_all(map, probe_timeout).await {
                let _ = terminate_child(&mut gen.child.inner, gen.pid, kill_grace).await;
                return Err(SpawnFailure::ready(&e));
            }
        }
        return Ok(gen);
    }
    let t_swap = Instant::now();
    if standby {
        return standby::finalize(gen, ready_timeout, probe_timeout, kill_grace, &tenant).await;
    }
    // Bounded settle for early-flipped in-flight requests — the
    // reload tears workerd service instances down, so a request that
    // started on the warm generation would be aborted. Already off
    // the route maps → only drains, never grows; the cap reuses the
    // do-switch waitUntil bound so the whole reload window stays
    // inside the ingress hold budget.
    let settle_cap = wu_grace.min(Duration::from_millis(300));
    let settle_end = Instant::now() + settle_cap;
    while early_slots.iter().any(|s| s.total_in_flight() > 0) && Instant::now() < settle_end {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // M2-r2: bounded waitUntil drain on the warm generation — the
    // reload rebuilds service instances, so its pending
    // `ctx.waitUntil` work is truncated exactly like the old
    // generation's at a serialized switch. Wait, bounded by the SAME
    // do-switch grace; whatever is still pending at the cap (or a
    // probe that never answered) is dropped and COUNTED, never
    // silently. Declared limitation: streaming/WebSocket sessions on
    // early-flipped workers are cut at this reload — no re-handshake.
    if let Some(endpoint) = gen.spec.waituntil_endpoint.clone() {
        let mut cut = !wu_grace.is_zero();
        if cut {
            let deadline = Instant::now() + wu_grace;
            let mut last: Option<u64>;
            loop {
                last = tokio::task::spawn_blocking({
                    let ep = endpoint.clone();
                    let t = probe_timeout;
                    move || wu_pending_probe(&ep, t)
                })
                .await
                .ok()
                .flatten();
                match last {
                    Some(0) => {
                        cut = false;
                        break;
                    }
                    Some(_) => {
                        if Instant::now() >= deadline {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    // Probe failed — the count is unknown; the marker
                    // wait below decides the process's real fate.
                    None => break,
                }
            }
        }
        if cut {
            crate::metrics::registry().inc(
                "of_host_waituntil_dropped_total",
                &[("reason", "swap_reload")],
                1.0,
            );
            tracing::warn!(
                tenant = %tenant,
                "waitUntil work dropped: prewarm reload cut pending or unknown waitUntil"
            );
        }
    }
    let final_text = match std::fs::read_to_string(&files.final_text) {
        Ok(t) => t,
        Err(e) => {
            // L1-r2: EVERY swap early-return terminates the warm
            // child — no orphan workerd survives a failed swap.
            let _ = terminate_child(&mut gen.child.inner, gen.pid, kill_grace).await;
            return Err(SpawnFailure {
                reason: "swap-io",
                detail: Some(format!("{e}")),
            });
        }
    };
    // MIG-13-r5: `workerd --watch` reloads by execve (see
    // `clear_declared_sockets`) — the exec'd image binds every unix
    // socket the final config declares while the twin's socket FILES
    // still exist → EADDRINUSE → kj fatal → the marker never comes
    // (e2e24). Clear exactly the declared paths inside this
    // generation's own sock dir BEFORE activation; a refusal
    // fails the swap closed — never unlink anything unproven.
    let sock_dir = gen.spec.work_dir.join("sock");
    if let Err(e) = clear_declared_sockets(&final_text, &sock_dir) {
        let _ = terminate_child(&mut gen.child.inner, gen.pid, kill_grace).await;
        return Err(SpawnFailure {
            reason: "swap-preclear",
            detail: Some(format!("{e}")),
        });
    }
    // The final config was compiled while the old generation served;
    // activation is only an atomic rename plus the tiny trigger rewrite,
    // so the exec'd image skips the large text parse and module reads.
    if let Err(e) = crate::prewarm::activate_compiled_config(&files) {
        let _ = terminate_child(&mut gen.child.inner, gen.pid, kill_grace).await;
        return Err(SpawnFailure {
            reason: "swap-io",
            detail: Some(format!("{e}")),
        });
    }
    // Marker wait — workerd re-emits every socket's listen event on
    // reload, but ONLY the final config carries `of-switch`, so the
    // marker can never arrive from a same-content reload of the
    // twin. Raw substring scan on the control stream — immune to a
    // partial line the warm spawn's parser may have buffered.
    const NEEDLE: &[u8] = b"\"socket\":\"of-switch\"";
    let deadline = Instant::now() + ready_timeout;
    let mut buf = [0u8; 4096];
    let mut carry: Vec<u8> = Vec::new();
    let mut total = 0usize;
    let mut child_died = false;
    let marker_seen = loop {
        if Instant::now() >= deadline {
            break false;
        }
        match gen.child.inner.try_wait() {
            // MIG-13-r5: a dead warm child can never emit the marker.
            // workerd OF #4 (`e699fea`) made environmental bind
            // failures fatal again even under `--watch`, so a stale
            // unix socket shows up here as a fast child exit
            // (`swap-child-exit`) exactly like the pre-1.20261120
            // binaries. The poll still covers every other reload crash
            // and any build that only reports the error: either way
            // the swap fails closed.
            Ok(Some(_)) | Err(_) => {
                child_died = true;
                break false;
            }
            Ok(None) => {}
        }
        let remain = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(
            remain.min(Duration::from_millis(100)),
            gen.control.read(&mut buf),
        )
        .await
        {
            Ok(Ok(0)) => break false,
            Ok(Ok(n)) => {
                total += n;
                if total > 256 * 1024 {
                    break false;
                }
                carry.extend_from_slice(&buf[..n]);
                if find_subslice(&carry, NEEDLE) {
                    break true;
                }
                if carry.len() > 8192 {
                    carry = carry.split_off(carry.len() - 4096);
                }
            }
            Ok(Err(_)) => break false,
            Err(_) => {}
        }
    };
    if !marker_seen {
        // The EOF/oversized/timeout breaks can still mean a dead
        // child — the exit may have landed between the last poll and
        // the read that broke the loop. One final poll BEFORE
        // terminate keeps the reason honest.
        if !child_died {
            child_died = gen
                .child
                .inner
                .try_wait()
                .map(|s| s.is_some())
                .unwrap_or(true);
        }
        let _ = terminate_child(&mut gen.child.inner, gen.pid, kill_grace).await;
        if child_died {
            tracing::warn!(
                tenant = %tenant,
                pid = gen.pid,
                "warm generation exited during swap reload; failing fast"
            );
            return Err(SpawnFailure {
                reason: "swap-child-exit",
                detail: None,
            });
        }
        return Err(SpawnFailure::ready(&ReadyError::Timeout));
    }
    crate::metrics::registry().observe(
        "of_host_do_switch_stage_seconds",
        &[("tenant", &tenant), ("stage", "swap")],
        t_swap.elapsed().as_secs_f64(),
    );
    // Re-probe every endpoint — a reload rebuilds listeners whose
    // config changed; a torn socket must fail closed here, never at
    // the first held request.
    for map in [
        &gen.endpoints,
        &gen.qconsumer_endpoints,
        &gen.wfops_endpoints,
        &gen.cron_endpoints,
    ] {
        if let Err(e) = crate::ready::probe_all(map, probe_timeout).await {
            let _ = terminate_child(&mut gen.child.inner, gen.pid, kill_grace).await;
            return Err(SpawnFailure::ready(&e));
        }
    }
    Ok(gen)
}

/// MIG-13-r5: unlink every unix socket path the final config will
/// re-bind at reload — BEFORE the compiled config is activated.
///
/// `workerd serve --watch` reloads by `execve()` of the same
/// binary+argv (workerd.c++ `CliMain::reloadFromConfigChange`,
/// v1.20260916.1): the pid survives but the process image does not —
/// the exec'd image re-binds every `unix:` socket the config
/// declares, and kj's `SocketAddress::bind` never unlinks a stale
/// pathname first (verified: `kj/async-io-unix.c++` has no unlink;
/// the EADDRINUSE at line 941 is the e2e24 crash site). The twin
/// config bound exactly these paths, so every re-bind collides with
/// its own stale file.
///
/// Scope is fail-closed, two proofs per path:
/// 1. the path must appear as a `unix:` bind inside the final
///    config's own `sockets` block (`unix_socket_bind_paths` — never
///    a disk path, external address, or prose `unix:` literal), AND
/// 2. its lexical parent must be exactly `sock_dir` — this
///    generation's own `sock/`. Anything else (relative path, `..`
///    escape, another generation's dir, an absolute path elsewhere)
///    aborts the swap instead of unlinking an unproven file. Lexical
///    equality is deliberate: no canonicalize, so a symlinked sock
///    dir or a missing entry can never widen the scope.
/// `remove_stale_socket` then re-checks the inode type WITHOUT
/// following links — a planted regular file or any symlink errors
/// out and survives (a dangling link would still block the bind),
/// and `NotFound` (the `of-sw.sock` marker the twin never bound)
/// is fine.
///
/// Isolation: the pass runs with host credentials — root under
/// `[isolation]` (the `sock/` dir itself is always host-created
/// 0700) or the shared tenant uid otherwise; unlink needs only the
/// parent dir's write bit, never the socket file's ownership, so no
/// `chown_isolated` is needed here.
///
/// A partial failure still fails closed: earlier paths are unlinked,
/// the warm child is terminated by the caller, the gen dir is
/// retired with its stale sockets, and the burned-prewarm retry
/// assembles a FRESH `gen-<n>` — no shared state leaks forward.
pub fn clear_declared_sockets(final_text: &str, sock_dir: &std::path::Path) -> std::io::Result<()> {
    for path in of_config::check::unix_socket_bind_paths(final_text) {
        if path.parent() != Some(sock_dir) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "declared socket {} outside generation sock dir {}",
                    path.display(),
                    sock_dir.display()
                ),
            ));
        }
        of_securefs::remove_stale_socket(&path)?;
    }
    Ok(())
}

/// MIG-13: workers that can reach DO storage through the binding
/// graph — DO/workflow declarers and their storage hosts, DO-binding
/// callers, and every worker that service-binds (transitively) into
/// that set. A worker outside the set has no in-process path to an
/// actor namespace, so routing it to the warm generation can never
/// touch scratch storage.
pub(super) fn do_tainted_workers(
    tenant: &snapshot_protocol::compute_desired::TenantDesired,
) -> std::collections::BTreeSet<String> {
    use snapshot_protocol::compute_desired::BindingDesired;
    let mut tainted: std::collections::BTreeSet<String> = Default::default();
    let mut callers: std::collections::BTreeMap<&str, Vec<&str>> = Default::default();
    for w in &tenant.workers {
        if !w.durable_object_classes.is_empty() || !w.workflows.is_empty() {
            tainted.insert(w.worker_id.clone());
        }
        for wf in &w.workflows {
            if let Some(t) = &wf.service_worker_id {
                tainted.insert(t.clone());
            }
        }
        for b in &w.bindings {
            match b {
                BindingDesired::DurableObject(d) => {
                    tainted.insert(w.worker_id.clone());
                    if let Some(t) = &d.service_worker_id {
                        tainted.insert(t.clone());
                    }
                }
                BindingDesired::Service(svc) => {
                    callers
                        .entry(svc.worker_id.as_str())
                        .or_default()
                        .push(w.worker_id.as_str());
                }
                // A workerLoader holder can pull a Durable Object class
                // out of dynamically-loaded code (`getDurableObjectClass`)
                // — an in-process path to an actor namespace that the
                // static binding graph cannot see. Taint it like a DO
                // declarer; service-binding callers taint transitively
                // below (a WorkerStub can cross RPC).
                BindingDesired::WorkerLoader(_) => {
                    tainted.insert(w.worker_id.clone());
                }
                _ => {}
            }
        }
    }
    // Reverse-propagate: a worker service-binding a tainted worker
    // reaches its namespace in-process — transitively tainted.
    let mut stack: Vec<String> = tainted.iter().cloned().collect();
    while let Some(t) = stack.pop() {
        if let Some(cs) = callers.get(t.as_str()) {
            for c in cs {
                if tainted.insert((*c).to_string()) {
                    stack.push((*c).to_string());
                }
            }
        }
    }
    tainted
}

/// Byte-slice `contains` — the control-stream marker scan.
fn find_subslice(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && hay.len() >= needle.len()
        && hay.windows(needle.len()).any(|w| w == needle)
}
