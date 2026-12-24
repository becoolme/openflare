//! The standby switch (`supervisor.doStandbySwitch`): a generation that
//! warms under `--do-standby` and takes the storage over on activation.
//! Also the twin config that generations warm on without it.

use super::*;

/// The twin config a generation warms on without `--do-standby`:
/// every `disk` service at scratch, the `of-switch` marker stripped,
/// written as the text twin beside its initial reload trigger.
pub(super) fn write_prewarm_twin(
    attempt: &TenantLaunchSpec,
    files: &crate::prewarm::PrewarmFiles,
) -> Result<(), String> {
    let text =
        std::fs::read_to_string(&attempt.config_path).map_err(|e| format!("config read: {e}"))?;
    let scratch = attempt.work_dir.join("prewarm-disks");
    let (variant, marker) = of_config::check::prewarm_variant(&text, &scratch)
        .map_err(|e| format!("prewarm variant: {e}"))?;
    if attempt.do_storage.is_some() && !marker {
        // A render without the waitUntil probe socket carries no
        // marker (MIG-13-r2) — the swap can never prove reload
        // completion, so the serialized path owns the switch.
        return Err("config lacks the of-switch marker".into());
    }
    // H1: the warm process runs as the tenant uid under isolation
    // — the scratch disk dirs and the live config must be
    // reachable by it (same ownership/mode logic as an assembled
    // generation dir), and the secret-bearing config lands 0600
    // via the shared atomic writer, tmp-in-dir + rename.
    crate::assemble::chown_gen_dir(&scratch, attempt.isolation)
        .map_err(|e| format!("prewarm scratch: {e}"))?;
    if let Ok(entries) = std::fs::read_dir(&scratch) {
        for e in entries.flatten() {
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                crate::assemble::chown_gen_dir(&e.path(), attempt.isolation)
                    .map_err(|e| format!("prewarm scratch: {e}"))?;
            }
        }
    }
    of_securefs::atomic_write(&files.live_text, variant.as_bytes(), 0o600)
        .map_err(|e| format!("live config write: {e}"))?;
    crate::assemble::chown_isolated(&files.live_text, attempt.isolation)
        .map_err(|e| format!("live config chown: {e}"))?;
    crate::prewarm::write_initial_trigger(files)
        .map_err(|e| format!("reload trigger write: {e}"))?;
    Ok(())
}

/// Tell a `--do-standby` process that its Durable Object storage is
/// free, and wait until it opened it. The caller has the old
/// generation's confirmed exit and this attempt's leases, as for a
/// launch on the real storage.
///
/// An error leaves the process in an unknown state — it may hold the
/// storage open already — so the caller must end it before anything
/// else is launched.
async fn activate_standby(gen: &mut PendingGen, timeout: Duration) -> Result<(), &'static str> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const ACTIVATED: &[u8] = b"{\"event\":\"activated\"}";
    // The listen events of sockets readiness did not wait for may
    // still be in front of the answer.
    const MAX_REPLY: usize = 256 * 1024;
    let deadline = tokio::time::Instant::now() + timeout;
    let talk = async {
        gen.control
            .write_all(b"{\"event\":\"activate\"}\n")
            .await
            .map_err(|_| "activate-control")?;
        let mut reply = Vec::new();
        let mut buf = [0u8; 4096];
        while reply.len() <= MAX_REPLY {
            match gen.control.read(&mut buf).await {
                Ok(0) | Err(_) => return Err("activate-control"),
                Ok(n) => reply.extend_from_slice(&buf[..n]),
            }
            // Whole lines only: the last piece may still grow.
            let mut lines = reply.split(|b| *b == b'\n');
            lines.next_back();
            if lines.any(|line| line == ACTIVATED) {
                return Ok(());
            }
        }
        Err("activate-control")
    };
    tokio::time::timeout_at(deadline, talk)
        .await
        .unwrap_or(Err("activate-timeout"))
}

/// Finish a switch to a generation in standby: activate it, then prove
/// every endpoint again. A failure leaves the process dead.
pub(super) async fn finalize(
    mut gen: PendingGen,
    ready_timeout: Duration,
    probe_timeout: Duration,
    kill_grace: Duration,
    tenant: &str,
) -> Result<PendingGen, SpawnFailure> {
    let t_swap = Instant::now();
    // Nothing is torn down: early-flipped requests and their
    // waitUntil work run on through the activation.
    if let Err(reason) = activate_standby(&mut gen, ready_timeout).await {
        let _ = terminate_child(&mut gen.child.inner, gen.pid, kill_grace).await;
        tracing::warn!(
            tenant = %tenant,
            pid = gen.pid,
            reason,
            "standby generation was not activated"
        );
        return Err(SpawnFailure {
            reason,
            detail: None,
        });
    }
    crate::metrics::registry().observe(
        "of_host_do_switch_stage_seconds",
        &[("tenant", tenant), ("stage", "swap")],
        t_swap.elapsed().as_secs_f64(),
    );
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
