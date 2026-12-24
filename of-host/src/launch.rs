//! `WorkerdLauncher` — typed child-process boundary.
//!
//! [`ProcessWorkerdLauncher`] spawns the tenant process with:
//!
//! - argv `workerd serve <config> --control-fd=3
//!   [--external-addr=<svc>=<addr>...] [extra_args...]` — the config is a
//!   path argument; secrets never reach argv.
//! - the child environment **cleared** then populated only from
//!   `spec.base_env` + `spec.env` (`SecretValue::expose()` is called at
//!   this boundary and nowhere else). Nothing is inherited from of-host.
//! - a `UnixStream::pair()` control channel whose child end is `dup2`'d
//!   onto fd 3 via `CommandExt::pre_exec` (the same mapping upstream's
//!   `command_fds::FdMapping{child_fd:3}` performs, without the crate).
//! - `process_group(0)` so the whole process group can be signalled
//!   (SIGTERM then SIGKILL) and `kill_on_drop` as a reaping safety net.
//! - piped stdout/stderr drained into byte/line counters — the content is
//!   tenant-controlled and may contain unregistered secrets, so it is
//!   never logged or retained (same discipline as upstream `LogCollector`
//!   which keeps lifecycle evidence, never bodies).

use crate::spec::TenantLaunchSpec;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};

/// fd the control channel is mapped onto inside the child
/// (`--control-fd=3`, matching upstream).
pub const CONTROL_FD: std::os::fd::RawFd = 3;

/// A spawned tenant process, not yet known-ready.
pub struct LaunchedWorkerd {
    /// Child pid (== pgid, the child is a process-group leader).
    pub pid: u32,
    /// Owned child handle (kill-on-drop is set — dropping without an
    /// explicit reap still SIGKILLs and reaps through tokio's orphan
    /// collector).
    pub child: Child,
    /// Parent end of the fd-3 control channel.
    pub control: tokio::net::UnixStream,
    /// Bounded counters for drained stdout/stderr.
    pub log_stats: Arc<ChildLogStats>,
}

/// Byte/line counters for drained child output — evidence without
/// retaining tenant-controlled bytes.
#[derive(Debug, Default)]
pub struct ChildLogStats {
    /// stdout bytes drained.
    pub stdout_bytes: Arc<AtomicU64>,
    /// stderr bytes drained.
    pub stderr_bytes: Arc<AtomicU64>,
    /// T25/L16: bounded, sanitized tail of the child's stderr —
    /// surfaced in launch-failure diagnostics so a real workerd's
    /// "why" is visible without a manual container shell.
    pub stderr_tail: Option<Arc<LogTail>>,
}

/// T25/L16: bounded tail of sanitized child stderr.
///
/// - At most [`LOG_TAIL_CAP`] bytes retained (drop-oldest).
/// - Control characters (except `\n`) are replaced with `.` — the
///   tail can go into logs/diagnostics without terminal escape or
///   log-injection risk.
/// - `redact` needles (every value handed to the child environment)
///   are replaced with `***` BEFORE the byte cap — a non-empty secret
///   is redacted at any length so it cannot survive in the retained tail.
#[derive(Debug)]
pub struct LogTail {
    inner: std::sync::Mutex<String>,
    needles: Vec<String>,
}

/// Max bytes of sanitized stderr retained per generation.
pub const LOG_TAIL_CAP: usize = 16 * 1024;
/// Max lines surfaced by [`LogTail::tail_lines`].
pub const LOG_TAIL_LINES: usize = 12;

impl LogTail {
    /// Fresh tail; `needles` are the values that must never appear —
    /// the caller passes every child-env value, including `spec.env`
    /// secrets and vars. Every non-empty value is redacted regardless
    /// of length; longest-first ordering keeps overlapping values from
    /// exposing a suffix.
    pub fn new(needles: Vec<String>) -> Self {
        let mut needles: Vec<String> = needles.into_iter().filter(|n| !n.is_empty()).collect();
        needles.sort_by_key(|n| std::cmp::Reverse(n.len()));
        needles.dedup();
        Self {
            inner: std::sync::Mutex::new(String::new()),
            needles,
        }
    }

    /// Sanitize (control chars → `.`, keep `\n`/`\t`) + needle
    /// redact — shared by [`push`] and the live stderr line emitter.
    pub fn sanitize(&self, chunk: &[u8]) -> String {
        let text = String::from_utf8_lossy(chunk);
        let mut clean = String::with_capacity(text.len());
        for ch in text.chars() {
            if ch == '\n' || (!ch.is_control() && ch != '\u{7f}') {
                clean.push(ch);
            } else if ch == '\n' || ch == '\t' {
                clean.push(ch);
            } else {
                clean.push('.');
            }
        }
        for needle in &self.needles {
            if clean.contains(needle.as_str()) {
                clean = clean.replace(needle.as_str(), "***");
            }
        }
        clean
    }

    /// Sanitize + redact + append; bounded at [`LOG_TAIL_CAP`].
    pub fn push(&self, chunk: &[u8]) {
        let clean = self.sanitize(chunk);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.push_str(&clean);
        if guard.len() > LOG_TAIL_CAP {
            // Drop the oldest surplus; align to a char boundary.
            let mut start = guard.len() - LOG_TAIL_CAP;
            while start < guard.len() && !guard.is_char_boundary(start) {
                start += 1;
            }
            guard.drain(..start);
        }
    }

    /// Last `n` non-empty lines — for failure diagnostics.
    pub fn tail_lines(&self, n: usize) -> String {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let lines: Vec<&str> = guard
            .lines()
            .rev()
            .filter(|l| !l.trim().is_empty())
            .take(n)
            .collect();
        lines.into_iter().rev().collect::<Vec<_>>().join("\n")
    }
}

/// Launch failures — never embed secrets, argv, or tenant data.
#[derive(Debug, thiserror::Error)]
pub enum LaunchError {
    /// The spec itself was unusable (binary missing, no endpoints, …).
    #[error("invalid launch spec: {0}")]
    Spec(&'static str),
    /// OS-level spawn/pipe/fd failure.
    #[error("spawn failed: {0}")]
    Io(#[source] io::Error),
    /// A configured and successfully initialized cgroup could not
    /// prepare or receive this generation.
    #[error("cgroup placement failed: {0}")]
    Cgroup(#[source] crate::cgroup::CgroupError),
}

/// Removes a prepared cgroup leaf when the launch future is dropped
/// before the child is spawned and the leaf is registered. The spawn
/// request can outlive a cancelled `launch` future, so cleanup cannot
/// rely on the normal post-spawn path alone.
struct PendingCgroupLeaf {
    cgroup: Arc<crate::cgroup::CgroupRuntime>,
    leaf: Option<crate::cgroup::CgroupLeaf>,
}

impl PendingCgroupLeaf {
    fn new(cgroup: Arc<crate::cgroup::CgroupRuntime>, leaf: crate::cgroup::CgroupLeaf) -> Self {
        Self {
            cgroup,
            leaf: Some(leaf),
        }
    }

    fn disarm(&mut self) {
        self.leaf = None;
    }
}

impl Drop for PendingCgroupLeaf {
    fn drop(&mut self) {
        if let Some(leaf) = self.leaf.take() {
            self.cgroup.remove_leaf_now(&leaf);
        }
    }
}

/// Spawn-side launcher abstraction.
#[async_trait::async_trait]
pub trait WorkerdLauncher: Send + Sync {
    /// Spawn the process for `spec`. Readiness is checked separately by
    /// [`crate::ready::wait_ready`] so callers own the timeout/kill policy.
    async fn launch(&self, spec: &TenantLaunchSpec) -> Result<LaunchedWorkerd, LaunchError>;
}

/// Production launcher: `workerd serve <config> --control-fd=3`.
/// The same code path launches `of-stub-workerd` in tests — the binary
/// is a spec input, so no stub-specific branch exists here.
#[derive(Debug, Default)]
pub struct ProcessWorkerdLauncher {
    /// Initialized delegated cgroup root. `None` is the default and
    /// also the documented degradation when the host has no delegated
    /// cgroup v2 subtree.
    cgroup: Option<Arc<crate::cgroup::CgroupRuntime>>,
}

impl ProcessWorkerdLauncher {
    /// Launcher with optional cgroup placement. Initialization is
    /// deliberately outside this type so a delegation failure can be
    /// logged once at startup and degrade to `None`.
    pub fn with_cgroup(cgroup: Option<Arc<crate::cgroup::CgroupRuntime>>) -> Self {
        Self { cgroup }
    }

    /// Fixed positional/flag arguments. `serve <config> --control-fd=3`
    /// first, then `--external-addr`, then caller extras. Secrets are
    /// impossible here by construction — nothing in argv is derived from
    /// `spec.env`.
    pub fn argv(spec: &TenantLaunchSpec) -> Vec<String> {
        let mut argv = vec![
            "serve".to_string(),
            spec.config_path.display().to_string(),
            format!("--control-fd={CONTROL_FD}"),
        ];
        argv.extend(external_addr_args(&spec.external_addrs));
        argv.extend(spec.extra_args.iter().cloned());
        argv
    }
}

/// Whether `workerd serve` knows `--do-standby`, by its help text. An
/// older binary would refuse to start with the flag.
pub async fn supports_do_standby(binary: &std::path::Path) -> bool {
    let help = tokio::process::Command::new(binary)
        .args(["serve", "--help"])
        .env_clear()
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(std::time::Duration::from_secs(10), help).await {
        Ok(Ok(out)) => [out.stdout, out.stderr]
            .iter()
            .any(|text| String::from_utf8_lossy(text).contains("--do-standby")),
        _ => false,
    }
}

/// `--external-addr=<service>=<addr>` argv fragments in the production
/// order/format. Shared by [`ProcessWorkerdLauncher::argv`] and tests
/// that spawn workerd outside the launcher (smoke paths drive the same
/// derivation — never hand-format the flag).
pub fn external_addr_args(external_addrs: &[of_config::ExternalAddr]) -> Vec<String> {
    external_addrs
        .iter()
        .map(|external| format!("--external-addr={}={}", external.service, external.address))
        .collect()
}

#[async_trait::async_trait]
impl WorkerdLauncher for ProcessWorkerdLauncher {
    async fn launch(&self, spec: &TenantLaunchSpec) -> Result<LaunchedWorkerd, LaunchError> {
        if spec.worker_endpoints.is_empty() {
            return Err(LaunchError::Spec("worker_endpoints"));
        }
        if !spec.binary.is_absolute() {
            return Err(LaunchError::Spec("binary"));
        }
        if !spec.binary.is_file() {
            return Err(LaunchError::Spec("binary"));
        }
        if !spec.config_path.is_file() {
            return Err(LaunchError::Spec("config_path"));
        }

        let (parent, child_end) =
            std::os::unix::net::UnixStream::pair().map_err(|e| LaunchError::Io(e.into()))?;
        parent.set_nonblocking(true).map_err(LaunchError::Io)?;
        let control = tokio::net::UnixStream::from_std(parent).map_err(LaunchError::Io)?;

        // Built as a std Command so the shared isolation helper
        // (`of_config::isolation`, also used by the `workerd test`
        // preflight) applies the env allowlist + privilege drop; then
        // converted for tokio's child plumbing.
        let mut std_cmd = std::process::Command::new(&spec.binary);
        std_cmd.args(ProcessWorkerdLauncher::argv(spec));
        std_cmd.stdin(Stdio::null());
        std_cmd.stdout(Stdio::piped());
        std_cmd.stderr(Stdio::piped());
        // Map the socketpair's child end onto fd 3. `dup2` is
        // async-signal-safe and clears CLOEXEC on the target, so fd 3
        // survives exec; the source fd is owned by the spawn request
        // and dropped on the spawner thread after spawn returns.
        // Registered FIRST: pre_exec hooks run in order.
        let child_raw = child_end.as_raw_fd();
        // SAFETY: the hook runs only async-signal-safe libc calls (fcntl/dup2) on a captured fd number, allocates nothing, and returns io::Error on failure.
        unsafe {
            std_cmd.pre_exec(move || {
                if child_raw == CONTROL_FD {
                    // dup2(fd, fd) is a no-op — the fd is already the
                    // target, just clear CLOEXEC so it survives exec.
                    if libc::fcntl(child_raw, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                } else if libc::dup2(child_raw, CONTROL_FD) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        // T13/M2 fail closed: applying a uid/gid identity requires
        // euid 0 (setgroups/setgid/setuid). If isolation is demanded
        // and we cannot apply it, refuse the launch rather than run
        // the tenant with host privileges.
        of_config::isolation::ensure_can_apply(spec.isolation).map_err(LaunchError::Spec)?;
        // With an initialized delegated cgroup, prepare this
        // generation's leaf before fork so the kernel object and its
        // limits exist before the process can start. Delegation itself
        // was probed once at startup; a leaf failure here is not a
        // silent degrade — it means the configured boundary is broken.
        let cgroup_leaf = match &self.cgroup {
            Some(cgroup) => Some(
                cgroup
                    .prepare_leaf(&spec.tenant_id, spec.generation)
                    .map_err(LaunchError::Cgroup)?,
            ),
            None => None,
        };
        // Attach in the child before the credential drop: cgroup.procs
        // is normally writable only with the launcher's credentials.
        // The hook itself uses raw libc calls suitable for pre-exec.
        if let Some(leaf) = &cgroup_leaf {
            crate::cgroup::attach_pre_exec(&mut std_cmd, leaf);
        }
        let mut pending_leaf = match (&self.cgroup, &cgroup_leaf) {
            (Some(cgroup), Some(leaf)) => {
                Some(PendingCgroupLeaf::new(Arc::clone(cgroup), leaf.clone()))
            }
            _ => None,
        };
        // T13/M2: the child environment is cleared and populated only
        // from `spec.base_env` + `spec.env`; with a `TenantIsolation`
        // the child drops privileges (setgroups → setgid → setuid),
        // and always gets RLIMIT_CORE=0 + no_new_privs + dumpable=0.
        // The shared helper is the single definition of that isolation.
        of_config::isolation::apply_with_rlimits(
            &mut std_cmd,
            spec.isolation,
            spec.base_env
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                // The only place a secret plaintext is materialized:
                // straight into the child environment, never
                // argv/logs/diagnostics.
                .chain(
                    spec.env
                        .iter()
                        .map(|(name, value)| (name.as_str(), value.expose())),
                ),
            spec.limits.rlimits,
        );
        // T34f2/R3: captured for the post-prctl reparent race check —
        // if of-host dies between fork and pre_exec, `getppid()`
        // already differs and the child must not exec orphaned.
        let host_pid = std::process::id();
        // SAFETY: the hook runs only async-signal-safe libc calls (prctl/getppid) on captured POD values, allocates nothing, and returns io::Error on failure.
        unsafe {
            std_cmd.pre_exec(move || {
                #[cfg(target_os = "linux")]
                {
                    // T34f/R3: die with the parent. `process_group(0)`
                    // + GroupChild only help while of-host LIVES to
                    // signal the group — a SIGKILL'd or crashed host
                    // orphans workerd entirely. PR_SET_PDEATHSIG fires
                    // when the SPAWNING thread exits: safe because
                    // every spawn runs on the dedicated resident
                    // `workerd-spawner` thread (see
                    // spawn_on_resident_thread) — tokio workers can be
                    // retired after block_in_place, this one cannot.
                    // Set AFTER the uid/gid drop: a credential change
                    // clears the parent-death signal.
                    // macOS has no equivalent — `workerd.pid` + the
                    // startup orphan reaper covers it.
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                // Standard race (both platforms): if the parent died
                // between fork and pre_exec, we're already reparented
                // — abort before exec instead of exec'ing an orphan.
                if libc::getppid() != host_pid as libc::pid_t {
                    return Err(io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
        let mut cmd = Command::from(std_cmd);
        cmd.process_group(0);
        cmd.kill_on_drop(true);
        // Keep the child fd alive across spawn: wrap it in an OwnedFd
        // moved into the spawn request, so cancellation of this async
        // frame cannot close it while the spawn is still queued.
        // SAFETY: the fd is a freshly created socketpair end that has not been wrapped or closed; from_raw_fd takes sole ownership, so it closes exactly once.
        let child_owned = unsafe { OwnedFd::from_raw_fd(child_end.into_raw_fd()) };
        // T34f2/R3: spawn on the resident spawner thread — see
        // spawn_on_resident_thread for why `Command::spawn` may not
        // run on an arbitrary tokio worker (pdeathsig's parent thread
        // must be one that never retires). The caller's runtime
        // Handle is entered inside the thread so tokio's SIGCHLD/
        // orphan plumbing still registers on the real driver.
        let mut child =
            match spawn_on_resident_thread(cmd, child_owned, tokio::runtime::Handle::current())
                .await
            {
                Ok(child) => child,
                // `pending_leaf` removes the empty leaf on this return
                // and on cancellation while the spawn request is queued.
                Err(error) => return Err(LaunchError::Io(error)),
            };

        if let (Some(cgroup), Some(leaf)) = (&self.cgroup, &cgroup_leaf) {
            cgroup.track_leaf(leaf);
        }
        if let Some(pending) = &mut pending_leaf {
            pending.disarm();
        }
        let pid = match child.id() {
            Some(pid) => pid,
            // The leaf is registered already; the cleaner removes it
            // after the child exit is reaped.
            None => return Err(LaunchError::Spec("pid")),
        };
        // T34f: pidfile `<workerd_pid> <host_pid>` — the STARTUP
        // reaper only kills a verified workerd whose owning host is
        // dead, so a live instance's generations can never be
        // reaped. Best-effort — the reaper also verifies the live
        // cmdline against this dir before any kill.
        let _ = std::fs::write(
            spec.work_dir.join("workerd.pid"),
            format!("{pid} {}\n", std::process::id()),
        );
        // T25/L16: stderr keeps a bounded sanitized+redacted tail for
        // failure diagnostics; stdout stays counters-only (tenant
        // stdout is arbitrary program output, stderr is where workerd
        // reports "why"). Needles = every env value handed to the
        // child — secrets and vars alike.
        let log_stats = Arc::new(ChildLogStats {
            stderr_tail: Some(Arc::new(LogTail::new(
                spec.env
                    .values()
                    .map(|v| v.expose().to_string())
                    .chain(spec.base_env.iter().map(|(_, v)| v.clone()))
                    .collect(),
            ))),
            ..Default::default()
        });
        if let Some(out) = child.stdout.take() {
            tokio::spawn(drain_pipe(out, log_stats.stdout_bytes.clone()));
        }
        if let Some(err) = child.stderr.take() {
            let counter = log_stats.stderr_bytes.clone();
            let tail = log_stats.stderr_tail.clone();
            tokio::spawn(drain_pipe_tailed(
                err,
                counter,
                tail,
                spec.tenant_id.clone(),
            ));
        }
        Ok(LaunchedWorkerd {
            pid,
            child,
            control,
            log_stats,
        })
    }
}

/// Drain a child output pipe, counting bytes. Content is discarded —
/// tenant stdout/stderr can carry unregistered secrets or source text.
async fn drain_pipe<R: tokio::io::AsyncRead + Unpin>(mut reader: R, counter: Arc<AtomicU64>) {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                counter.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
    }
}

/// T34d: live stderr lines emitted per generation; beyond the cap a
/// single trailing summary reports how many were suppressed. Bounds:
/// line length [`LOG_STDERR_LINE_MAX`], count [`LOG_STDERR_LIVE_MAX`].
const LOG_STDERR_LINE_MAX: usize = 400;
const LOG_STDERR_LIVE_MAX: u64 = 64;
/// Largest partial line retained between chunks before it is flushed.
const LOG_STDERR_PENDING_MAX: usize = 4 * 1024;

/// T25/L16: stderr drain — byte counter plus a bounded, sanitized,
/// secret-redacted tail retained in [`LogTail`] for diagnostics.
/// T34d: each sanitized line also reaches the host log at WARN —
/// workerd's uncaught-exception output was invisible before (a
/// tenant 500 with zero evidence anywhere; the D1 standalone e2e
/// failure). Lines are needle-redacted and length-bounded; request
/// bodies never appear because stderr is workerd's own channel.
async fn drain_pipe_tailed<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    counter: Arc<AtomicU64>,
    tail: Option<Arc<LogTail>>,
    tenant: String,
) {
    let mut buf = [0u8; 8192];
    let mut pending = String::new();
    let mut emitted: u64 = 0;
    let mut suppressed: u64 = 0;
    // P3c-2: `of_host_do_alarm_fired_total` — workerd emits NO
    // verified success line for a fired alarm on the pinned binary
    // (checked: a confirmed alarm run produces zero stderr; only the
    // failure/cancel strings below exist). We do NOT fabricate a
    // signal. Deployments running a workerd build that DOES emit a
    // verified completion line may set
    // `OF_DO_ALARM_FIRED_PATTERN=<substring>`; the counter stays 0
    // otherwise, and the metric only ever reflects a real log line.
    let fired_pattern = std::env::var("OF_DO_ALARM_FIRED_PATTERN")
        .ok()
        .filter(|p| !p.is_empty() && p.len() <= 256);
    let emit = |line: &str, emitted: &mut u64, suppressed: &mut u64, tenant: &str| {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            return;
        }
        // P3c-1: DO alarm observability — workerd emits stable stderr
        // strings for alarm failures/cancels (verified against the
        // pinned binary): "Failed to run alarm", "Alarm exceeded its
        // allowed execution time", "output lock broke during alarm",
        // "alarm handler canceled". Classified BEFORE the live-line
        // cap so a stderr flood can't hide alarm failures. There is
        // NO success log line for a fired alarm — a `fired` counter
        // needs handler-level instrumentation (P3c-2); anything else
        // would be fabricated.
        if trimmed.contains("Failed to run alarm")
            || trimmed.contains("Alarm exceeded its allowed execution time")
            || trimmed.contains("output lock broke during alarm")
        {
            crate::metrics::registry().inc(
                "of_host_do_alarm_stderr_events_total",
                &[("tenant", tenant), ("kind", "failure")],
                1.0,
            );
            crate::metrics::registry().inc(
                "of_host_do_alarm_failed_total",
                &[("tenant", tenant)],
                1.0,
            );
        } else if trimmed.contains("alarm handler canceled") {
            crate::metrics::registry().inc(
                "of_host_do_alarm_stderr_events_total",
                &[("tenant", tenant), ("kind", "canceled")],
                1.0,
            );
        }
        if let Some(p) = &fired_pattern {
            if trimmed.contains(p.as_str()) {
                crate::metrics::registry().inc(
                    "of_host_do_alarm_fired_total",
                    &[("tenant", tenant)],
                    1.0,
                );
            }
        }
        if *emitted >= LOG_STDERR_LIVE_MAX {
            *suppressed += 1;
            return;
        }
        *emitted += 1;
        let bounded = if trimmed.len() > LOG_STDERR_LINE_MAX {
            let mut end = LOG_STDERR_LINE_MAX;
            while end > 0 && !trimmed.is_char_boundary(end) {
                end -= 1;
            }
            format!("{}…(+{}B)", &trimmed[..end], trimmed.len() - end)
        } else {
            trimmed.to_string()
        };
        tracing::warn!(tenant, "workerd stderr: {bounded}");
    };
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => {
                emit(&pending, &mut emitted, &mut suppressed, &tenant);
                if suppressed > 0 {
                    tracing::warn!(
                        tenant,
                        "workerd stderr: {suppressed} lines suppressed past {LOG_STDERR_LIVE_MAX}"
                    );
                }
                return;
            }
            Ok(n) => {
                counter.fetch_add(n as u64, Ordering::Relaxed);
                let Some(tail) = &tail else { continue };
                tail.push(&buf[..n]);
                pending.push_str(&tail.sanitize(&buf[..n]));
                while let Some(pos) = pending.find('\n') {
                    let line = pending[..pos].to_string();
                    pending.drain(..=pos);
                    emit(&line, &mut emitted, &mut suppressed, &tenant);
                }
                if pending.len() > LOG_STDERR_PENDING_MAX {
                    let line = std::mem::take(&mut pending);
                    emit(&line, &mut emitted, &mut suppressed, &tenant);
                }
            }
        }
    }
}

/// T34f2/R3: run every `Command::spawn` on ONE resident thread.
/// `PR_SET_PDEATHSIG` binds to the *spawning thread* — tokio worker
/// threads may be retired (notably after `block_in_place`
/// conversions, used by asset_sync/bundle_http), which would then
/// SIGKILL workerd while of-host is perfectly healthy. A dedicated
/// thread has process lifetime by construction: pdeathsig can only
/// fire when the process is actually gone. The caller's runtime
/// Handle travels with the request and is `enter()`ed inside the
/// thread so `tokio::process` registers SIGCHLD/orphan plumbing on
/// the real driver; the thread itself holds no child handles beyond
/// the synchronous cleanup of an abandoned spawn.
async fn spawn_on_resident_thread(
    cmd: Command,
    control_fd: OwnedFd,
    handle: tokio::runtime::Handle,
) -> io::Result<Child> {
    use std::sync::mpsc::{channel, Sender};
    use std::sync::OnceLock;
    enum Req {
        Spawn(
            Command,
            OwnedFd,
            tokio::runtime::Handle,
            tokio::sync::oneshot::Sender<io::Result<SpawnedChildGuard>>,
        ),
    }
    static TX: OnceLock<Sender<Req>> = OnceLock::new();
    let tx = TX.get_or_init(|| {
        let (tx, rx) = channel::<Req>();
        std::thread::Builder::new()
            .name("workerd-spawner".into())
            .spawn(move || {
                while let Ok(Req::Spawn(mut cmd, control_fd, handle, resp)) = rx.recv() {
                    #[cfg(test)]
                    let test_gate = take_spawn_test_gate_for(&cmd);
                    #[cfg(test)]
                    if let Some(gate) = &test_gate {
                        gate.wait_for_release_and_probe(control_fd.as_raw_fd());
                    }
                    let spawned = {
                        let _guard = handle.enter();
                        cmd.spawn().map(SpawnedChildGuard::new)
                    };
                    // The raw fd number captured by `pre_exec` is owned by
                    // this request until `spawn()` returns. Only after the
                    // child has either exec'd (with the fd duplicated onto
                    // fd 3) or reported a pre-exec error may this copy close.
                    drop(control_fd);
                    #[cfg(test)]
                    let spawn_ok = spawned.is_ok();
                    #[cfg(test)]
                    let child_pid = spawned.as_ref().ok().and_then(|child| child.pid);
                    if let Err(returned) = resp.send(spawned) {
                        // The requester was cancelled while this spawn was
                        // queued or in progress. `kill_on_drop` would signal
                        // only the leader pid and would not guarantee a reap;
                        // explicitly kill the process group and synchronously
                        // collect the leader before servicing another launch.
                        if let Ok(child) = returned {
                            kill_reap_unclaimed_child(child.into_inner());
                        }
                    }
                    #[cfg(test)]
                    if let Some(gate) = &test_gate {
                        gate.finish(spawn_ok, child_pid);
                    }
                }
            })
            .expect("workerd spawner thread");
        tx
    });
    let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
    tx.send(Req::Spawn(cmd, control_fd, handle, resp_tx))
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "workerd spawner thread gone"))?;
    resp_rx
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "workerd spawner response lost"))?
        .map(SpawnedChildGuard::into_inner)
}

/// A child while it is still inside the spawner response channel.
/// `oneshot::Sender::send` succeeds once the value is stored, but the
/// requester can still be cancelled before it polls the receiver. If that
/// unreceived response is dropped, `kill_on_drop` alone would signal only
/// the leader; this guard first signals the process group. Successful
/// receipt disarms the guard before the caller takes ownership.
struct SpawnedChildGuard {
    child: Option<Child>,
    pid: Option<u32>,
}

impl SpawnedChildGuard {
    fn new(child: Child) -> Self {
        let pid = child.id();
        Self {
            child: Some(child),
            pid,
        }
    }

    fn into_inner(mut self) -> Child {
        self.child.take().expect("spawned child guard")
    }
}

impl Drop for SpawnedChildGuard {
    fn drop(&mut self) {
        if self.child.is_some() {
            if let Some(pid) = self.pid {
                signal_process_group(pid, libc::SIGKILL);
            }
        }
    }
}

/// Long enough for a SIGKILLed child to become reaped in every normal
/// case; a kernel-uninterruptible process must not wedge the one spawner
/// thread (and with it every later tenant launch) forever.
const UNCLAIMED_CHILD_REAP_TIMEOUT: Duration = Duration::from_secs(10);

/// Kill and reap a successfully spawned child whose response receiver has
/// already gone away. `process_group(0)` runs before exec, and a fork/exec
/// spawn with pre-exec hooks only returns success after exec or reports the
/// child-side error, so the process group already exists here. The explicit
/// leader kill is a backstop if child code moves itself out of that group
/// during the tiny exec-to-cleanup window; it is not the `kill_on_drop`
/// fallback. `try_wait` reaps the leader directly. If even SIGKILL cannot
/// complete inside the bound, dropping the tokio handle leaves it to the
/// orphan collector rather than blocking every later launch forever.
fn kill_reap_unclaimed_child(mut child: Child) {
    let pid = child.id();
    if let Some(pid) = pid {
        signal_process_group(pid, libc::SIGKILL);
    }
    let _ = child.start_kill();
    let deadline = std::time::Instant::now() + UNCLAIMED_CHILD_REAP_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) if std::time::Instant::now() >= deadline => {
                if let Some(pid) = pid {
                    tracing::warn!(
                        pid,
                        "cancelled workerd spawn did not reap within 10s; continuing in the orphan collector"
                    );
                }
                return;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(1)),
        }
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Default)]
struct SpawnTestGateState {
    entered: bool,
    release: bool,
    fd_open_after_release: Option<bool>,
    fd_socket_after_release: Option<bool>,
    finished: bool,
    spawn_ok: bool,
    child_pid: Option<u32>,
}

#[cfg(test)]
struct SpawnTestGate {
    expected_program: std::path::PathBuf,
    state: std::sync::Mutex<SpawnTestGateState>,
    changed: std::sync::Condvar,
}

#[cfg(test)]
static SPAWN_TEST_GATE: std::sync::Mutex<Option<Arc<SpawnTestGate>>> = std::sync::Mutex::new(None);

/// The gate is process-global and consumed by the next matching spawn.
/// Tests that install one must not overlap.
#[cfg(test)]
static SPAWN_TEST_GATE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
impl SpawnTestGate {
    fn install(expected_program: std::path::PathBuf) -> Arc<Self> {
        let gate = Arc::new(Self {
            expected_program,
            state: std::sync::Mutex::new(SpawnTestGateState::default()),
            changed: std::sync::Condvar::new(),
        });
        *SPAWN_TEST_GATE.lock().expect("spawn test gate") = Some(gate.clone());
        gate
    }

    fn wait_for_release_and_probe(&self, fd: std::os::fd::RawFd) {
        let mut state = self.state.lock().expect("spawn test gate state");
        state.entered = true;
        self.changed.notify_all();
        while !state.release {
            state = self.changed.wait(state).expect("spawn test gate state");
        }

        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        let rc = loop {
            // SAFETY: `stat` points at writable memory sized for the platform
            // `struct stat`; `fd` is only probed, never consumed or modified.
            let rc = unsafe { libc::fstat(fd, stat.as_mut_ptr()) };
            if rc == 0 {
                break rc;
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                break rc;
            }
        };
        if rc == 0 {
            // SAFETY: fstat succeeded, so the kernel initialized the struct.
            let stat = unsafe { stat.assume_init() };
            state.fd_open_after_release = Some(true);
            state.fd_socket_after_release = Some((stat.st_mode & libc::S_IFMT) == libc::S_IFSOCK);
        } else {
            state.fd_open_after_release = Some(false);
            state.fd_socket_after_release = Some(false);
        }
    }

    fn finish(&self, spawn_ok: bool, child_pid: Option<u32>) {
        let mut state = self.state.lock().expect("spawn test gate state");
        state.spawn_ok = spawn_ok;
        state.child_pid = child_pid;
        state.finished = true;
        self.changed.notify_all();
    }

    fn release(&self) {
        let mut state = self.state.lock().expect("spawn test gate state");
        state.release = true;
        self.changed.notify_all();
    }

    fn snapshot(&self) -> SpawnTestGateState {
        *self.state.lock().expect("spawn test gate state")
    }
}

#[cfg(test)]
fn take_spawn_test_gate_for(cmd: &Command) -> Option<Arc<SpawnTestGate>> {
    let mut installed = SPAWN_TEST_GATE.lock().expect("spawn test gate");
    let matches = installed
        .as_ref()
        .is_some_and(|gate| gate.expected_program.as_os_str() == cmd.as_std().get_program());
    if matches {
        installed.take()
    } else {
        None
    }
}

/// T13/L1: process-group guard. `kill_on_drop` on a `tokio::process::
/// Child` SIGKILLs only the leader PID — forked helpers or JIT workers
/// spawned BELOW the leader would leak. `process_group(0)` at spawn made
/// the child its group leader, so dropping this guard SIGKILLs the
/// whole group. Drop order: the guard's `drop` signals the group first,
/// then field drop reaps the leader via tokio's orphan collector.
pub struct GroupChild {
    /// The spawned child (leader of its process group).
    pub inner: Child,
    /// Leader PID — doubles as the process-group id.
    pub pid: u32,
}

impl GroupChild {
    /// Wrap a spawned child; `pid` must equal `child.id()`.
    pub fn wrap(child: Child, pid: u32) -> Self {
        Self { inner: child, pid }
    }
}

impl Drop for GroupChild {
    fn drop(&mut self) {
        // Idempotent — ESRCH on an already-dead group is ignored.
        signal_process_group(self.pid, libc::SIGKILL);
    }
}

/// Signal the process group led by `pid` (the launcher made the child a
/// group leader). Errors are swallowed by callers that proceed to the
/// next escalation step anyway.
pub fn signal_process_group(pid: u32, sig: libc::c_int) {
    // SAFETY: kill(2) with a negative pid signals the process group led by that pid; callers only pass groups they spawned. The return value is deliberately ignored: escalation continues (or the group is already gone, ESRCH) regardless.
    unsafe {
        libc::kill(-(pid as i32), sig);
    }
}

/// Graceful terminate for a still-owned child: SIGTERM the group, wait up
/// to `grace`, escalate to SIGKILL, then wait for reaping. The owned
/// `Child` must be re-awaited (or dropped) afterwards by the caller.
pub async fn terminate_child(child: &mut Child, pid: u32, grace: Duration) {
    signal_process_group(pid, libc::SIGTERM);
    match tokio::time::timeout(grace, child.wait()).await {
        Ok(_) => return,
        Err(_) => {
            signal_process_group(pid, libc::SIGKILL);
            let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
        }
    }
}

/// `kill(pid, 0)` liveness probe — `false` when the process is gone
/// (already reaped or never existed), `true` when it lives or when the
/// signal is merely denied (EPERM means a live foreign process).
pub fn pid_alive(pid: u32) -> bool {
    // SAFETY: signal 0 performs only the existence/permission probe; it has no preconditions beyond the pid value.
    unsafe {
        if libc::kill(pid as i32, 0) == 0 {
            return true;
        }
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(test)]
mod launch_security_tests {
    use super::*;
    use crate::endpoint::WorkerEndpoint;
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::atomic::AtomicU64;
    use std::sync::Arc;

    mod write_executable {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../test-support/write_executable.rs"
        ));
    }

    struct KillGroupOnDrop(Option<u32>);
    impl Drop for KillGroupOnDrop {
        fn drop(&mut self) {
            if let Some(pid) = self.0 {
                signal_process_group(pid, libc::SIGKILL);
            }
        }
    }

    fn write_executable_script(path: &Path, contents: &str) {
        write_executable::write_executable_script(path, contents, 0o755);
    }

    fn cancellation_spec(dir: &Path) -> TenantLaunchSpec {
        let binary = dir.join("sleeper.sh");
        write_executable_script(&binary, "#!/bin/sh\nexec /bin/sleep 3600\n");
        let config_path = dir.join("config.json");
        std::fs::write(&config_path, "{}\n").expect("write config");
        let mut worker_endpoints = BTreeMap::new();
        worker_endpoints.insert(
            "w".to_string(),
            WorkerEndpoint::Unix(dir.join("sock").join("w.sock")),
        );
        TenantLaunchSpec {
            tenant_id: "cancelled-launch".into(),
            binary,
            config_path,
            config_digest: "d".into(),
            work_dir: dir.to_path_buf(),
            external_addrs: vec![],
            env: Default::default(),
            base_env: Default::default(),
            images_endpoints: Default::default(),
            worker_endpoints,
            qconsumer_endpoints: Default::default(),
            wfops_endpoints: Default::default(),
            cron_endpoints: Default::default(),
            wfop_tokens: Default::default(),
            limits: crate::spec::ResourceLimits::default(),
            heartbeat_endpoint: None,
            waituntil_endpoint: None,
            extra_args: vec![],
            generation: 1,
            isolation: None,
            relaunch: None,
            do_storage: None,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_queued_launch_keeps_control_fd_and_reaps_child() {
        let _gate_lock = SPAWN_TEST_GATE_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let dir = tempfile::tempdir().expect("tempdir");
        let spec = cancellation_spec(dir.path());
        let gate = SpawnTestGate::install(spec.binary.clone());
        struct ReleaseOnDrop(Arc<SpawnTestGate>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                self.0.release();
            }
        }
        let _release_on_drop = ReleaseOnDrop(gate.clone());
        let launcher = ProcessWorkerdLauncher::default();
        let launch = tokio::spawn(async move { launcher.launch(&spec).await });

        let mut entered = false;
        for _ in 0..1000 {
            if gate.snapshot().entered {
                entered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(entered, "spawner did not receive the launch request");

        launch.abort();
        let joined = launch.await;
        assert!(
            matches!(joined, Err(error) if error.is_cancelled()),
            "the queued launch future must be fully cancelled before spawn resumes"
        );
        gate.release();

        let mut finished = false;
        for _ in 0..1000 {
            if gate.snapshot().finished {
                finished = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(finished, "spawner did not finish the cancelled launch");
        let state = gate.snapshot();
        // A regression must not leave the 3600-second sleeper behind
        // when an assertion fails.
        let mut kill_group_on_drop = KillGroupOnDrop(state.child_pid);
        assert_eq!(
            state.fd_open_after_release,
            Some(true),
            "the spawn request must still own the control fd after cancellation"
        );
        assert_eq!(
            state.fd_socket_after_release,
            Some(true),
            "the owned fd must still be the socketpair end, not a recycled descriptor"
        );
        assert!(
            state.spawn_ok,
            "spawn must not fail when the requester is cancelled"
        );
        let pid = state.child_pid.expect("successful spawn has a pid");
        assert!(
            !pid_alive(pid),
            "abandoned child {pid} must be killed and reaped"
        );
        kill_group_on_drop.0 = None;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unreceived_spawn_response_kills_whole_process_group() {
        let dir = tempfile::tempdir().expect("tempdir");
        let binary = dir.path().join("grouped-sleeper.sh");
        write_executable_script(
            &binary,
            "#!/bin/sh\n/bin/sleep 3600 &\necho $! > \"$1\"\nwait\n",
        );
        let helper_pid_path = dir.path().join("helper.pid");
        let mut cmd = Command::new(&binary);
        cmd.arg(&helper_pid_path);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd.process_group(0);
        cmd.kill_on_drop(true);
        let child = cmd.spawn().expect("spawn grouped sleeper");
        let leader_pid = child.id().expect("spawned child pid");

        let mut helper_pid = None;
        for _ in 0..1000 {
            if let Ok(contents) = std::fs::read_to_string(&helper_pid_path) {
                if let Ok(pid) = contents.trim().parse::<u32>() {
                    helper_pid = Some(pid);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let helper_pid = helper_pid.expect("grouped sleeper did not start its helper");
        // A regression must not leave the helper behind when an assertion fails.
        let mut kill_group_on_drop = KillGroupOnDrop(Some(leader_pid));

        // This is the linearizable cancellation case: the response was sent
        // successfully, but the requester is dropped before receiving it. A
        // leader-only kill would leave the shell's helper running.
        let (resp_tx, resp_rx) = tokio::sync::oneshot::channel::<io::Result<SpawnedChildGuard>>();
        assert!(
            resp_tx.send(Ok(SpawnedChildGuard::new(child))).is_ok(),
            "response receiver is still present"
        );
        drop(resp_rx);

        let mut reaped = false;
        for _ in 0..1000 {
            if !pid_alive(leader_pid) && !pid_alive(helper_pid) {
                reaped = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            reaped,
            "unreceived spawn response must kill leader {leader_pid} and helper {helper_pid}"
        );
        kill_group_on_drop.0 = None;
    }

    #[cfg(target_os = "linux")]
    fn proc_limit(body: &str, label: &str) -> Option<(u64, u64)> {
        let line = body.lines().find(|line| line.starts_with(label))?;
        let rest = line.strip_prefix(label)?;
        let mut fields = rest.split_whitespace();
        let soft = fields.next()?.parse().ok()?;
        let hard = fields.next()?.parse().ok()?;
        Some((soft, hard))
    }

    #[cfg(target_os = "linux")]
    fn inherited_hard_is_at_least(label: &str, needed: u64) -> bool {
        let Ok(body) = std::fs::read_to_string("/proc/self/limits") else {
            return false;
        };
        let Some(line) = body.lines().find(|line| line.starts_with(label)) else {
            return false;
        };
        let mut fields = line
            .strip_prefix(label)
            .unwrap_or_default()
            .split_whitespace();
        let _soft = fields.next();
        match fields.next() {
            Some("unlimited") => true,
            Some(value) => value.parse::<u64>().is_ok_and(|hard| hard >= needed),
            None => false,
        }
    }

    #[cfg(target_os = "linux")]
    fn write_probe_script(path: &Path) {
        write_executable_script(
            path,
            "#!/bin/sh\n\
             out=\"$OF_LIMIT_PROBE_OUT\"\n\
             : > \"$out\" || exit 9\n\
             while IFS= read -r line; do printf '%s\\n' \"$line\" >> \"$out\"; done < /proc/self/limits\n\
             printf '%s\\n' '--cgroup--' >> \"$out\"\n\
             while IFS= read -r line; do printf '%s\\n' \"$line\" >> \"$out\"; done < /proc/self/cgroup\n\
             printf '%s\\n' '--done--' >> \"$out\"\n\
             IFS= read -r _ <&3\n",
        );
    }

    #[cfg(target_os = "linux")]
    async fn wait_probe_output(path: &Path) -> String {
        for _ in 0..200 {
            if let Ok(body) = std::fs::read_to_string(path) {
                if body.contains("--done--") {
                    return body;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("probe output did not appear at {}", path.display());
    }

    /// A fake workerd observes the exact configured rlimits in
    /// `/proc/self/limits`. The spec has no per-tenant identity, so the
    /// per-uid RLIMIT_NPROC stays inherited from the launcher.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fake_workerd_reports_configured_rlimits() {
        for (label, needed) in [
            ("Max open files", 64),
            ("Max processes", 64),
            ("Max file size", 1024 * 1024),
        ] {
            if !inherited_hard_is_at_least(label, needed) {
                eprintln!("skipping: inherited hard limit for {label} is below {needed}");
                return;
            }
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let mut spec = cancellation_spec(dir.path());
        let binary = dir.path().join("probe-workerd.sh");
        write_probe_script(&binary);
        let output = dir.path().join("probe.out");
        spec.binary = binary;
        spec.base_env.insert(
            "OF_LIMIT_PROBE_OUT".to_string(),
            output.display().to_string(),
        );
        spec.limits.rlimits = of_config::isolation::ProcessRlimits {
            max_open_files: Some(64),
            max_processes: Some(64),
            max_file_size_bytes: Some(1024 * 1024),
        };
        let launched = ProcessWorkerdLauncher::default()
            .launch(&spec)
            .await
            .expect("launch probe");
        let mut kill_group_on_drop = KillGroupOnDrop(Some(launched.pid));
        let mut child = launched.child;

        let body = wait_probe_output(&output).await;
        assert_eq!(
            proc_limit(&body, "Max open files"),
            Some((64, 64)),
            "{body}"
        );
        let inherited = std::fs::read_to_string("/proc/self/limits").expect("own limits");
        assert_eq!(
            proc_limit(&body, "Max processes"),
            proc_limit(&inherited, "Max processes"),
            "{body}"
        );
        assert_eq!(
            proc_limit(&body, "Max file size"),
            Some((1024 * 1024, 1024 * 1024)),
            "{body}"
        );
        terminate_child(&mut child, launched.pid, Duration::from_millis(500)).await;
        kill_group_on_drop.0 = None;
    }

    /// Delegated-cgroup acceptance coverage. The environment variable
    /// must name a dedicated empty cgroup v2 directory whose parent has
    /// delegated memory/pids/cpu into it. CI and ordinary dev machines
    /// normally do not hand out such a subtree, so absence of the
    /// variable skips this environment-dependent integration test.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn delegated_cgroup_leaf_contains_fake_workerd() {
        let Ok(root) = std::env::var("OF_TEST_CGROUP_ROOT") else {
            eprintln!("skipping: OF_TEST_CGROUP_ROOT is not set");
            return;
        };
        let root = std::path::PathBuf::from(root);
        let limits = crate::spec::TenantCgroupLimits {
            memory_max_bytes: Some(64 * 1024 * 1024),
            pids_max: Some(64),
            cpu_quota_us: Some(50_000),
            cpu_period_us: 100_000,
        };
        let runtime = crate::cgroup::CgroupRuntime::initialize(&root, limits)
            .expect("OF_TEST_CGROUP_ROOT must be a delegated cgroup v2 root");
        let launcher = ProcessWorkerdLauncher::with_cgroup(Some(runtime.clone()));

        let dir = tempfile::tempdir().expect("tempdir");
        let mut spec = cancellation_spec(dir.path());
        let binary = dir.path().join("probe-workerd.sh");
        write_probe_script(&binary);
        let output = dir.path().join("probe.out");
        spec.binary = binary;
        spec.tenant_id = "cgroup-probe".to_string();
        spec.generation = 77;
        spec.base_env.insert(
            "OF_LIMIT_PROBE_OUT".to_string(),
            output.display().to_string(),
        );
        let launched = launcher.launch(&spec).await.expect("launch cgroup probe");
        let mut kill_group_on_drop = KillGroupOnDrop(Some(launched.pid));
        let mut child = launched.child;

        let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b"cgroup-probe"));
        let prefix = format!("of-{}-g77-", &digest[..16]);
        let leaf = std::fs::read_dir(&root)
            .expect("read cgroup root")
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .find(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(&prefix))
            })
            .expect("generation leaf exists");
        let body = wait_probe_output(&output).await;
        let leaf_name = leaf.file_name().expect("leaf name").to_string_lossy();
        assert!(
            body.lines()
                .any(|line| line.starts_with("0::/") && line.contains(leaf_name.as_ref())),
            "child must run in the generation leaf {leaf_name}: {body}"
        );
        assert_eq!(
            std::fs::read_to_string(leaf.join("memory.max"))
                .expect("memory.max")
                .trim(),
            (64 * 1024 * 1024).to_string()
        );
        assert_eq!(
            std::fs::read_to_string(leaf.join("pids.max"))
                .expect("pids.max")
                .trim(),
            "64"
        );
        assert_eq!(
            std::fs::read_to_string(leaf.join("cpu.max"))
                .expect("cpu.max")
                .trim(),
            "50000 100000"
        );

        terminate_child(&mut child, launched.pid, Duration::from_millis(500)).await;
        let mut removed = false;
        for _ in 0..100 {
            if !leaf.exists() {
                removed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(removed, "empty generation leaf must be cleaned up");
        kill_group_on_drop.0 = None;

        // A cancelled launch drops its future while the spawn request is
        // still queued. The prepared leaf must not survive that path.
        let _gate_lock = SPAWN_TEST_GATE_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let cancelled_dir = tempfile::tempdir().expect("tempdir");
        let mut cancelled_spec = cancellation_spec(cancelled_dir.path());
        let cancelled_binary = cancelled_dir.path().join("cancelled-probe.sh");
        write_executable_script(&cancelled_binary, "#!/bin/sh\nexec /bin/sleep 3600\n");
        cancelled_spec.binary = cancelled_binary.clone();
        cancelled_spec.tenant_id = "cgroup-cancelled".to_string();
        cancelled_spec.generation = 78;
        let gate = SpawnTestGate::install(cancelled_binary);
        struct ReleaseOnDrop(Arc<SpawnTestGate>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                self.0.release();
            }
        }
        let _release_on_drop = ReleaseOnDrop(gate.clone());
        let launcher = ProcessWorkerdLauncher::with_cgroup(Some(runtime));
        let launch = tokio::spawn(async move { launcher.launch(&cancelled_spec).await });
        let mut entered = false;
        for _ in 0..1000 {
            if gate.snapshot().entered {
                entered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            entered,
            "spawner did not receive the cancelled cgroup launch"
        );
        launch.abort();
        assert!(
            launch.await.is_err(),
            "the queued cgroup launch must be cancelled"
        );
        gate.release();
        let mut finished = false;
        for _ in 0..1000 {
            if gate.snapshot().finished {
                finished = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            finished,
            "spawner did not finish the cancelled cgroup launch"
        );
        let state = gate.snapshot();
        let mut kill_group_on_drop = KillGroupOnDrop(state.child_pid);
        if let Some(pid) = state.child_pid {
            for _ in 0..1000 {
                if !pid_alive(pid) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                !pid_alive(pid),
                "cancelled cgroup child {pid} must be reaped"
            );
        }
        let cancelled_digest =
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b"cgroup-cancelled"));
        let cancelled_prefix = format!("of-{}-g78-", &cancelled_digest[..16]);
        let mut cleaned = false;
        for _ in 0..100 {
            let present = std::fs::read_dir(&root)
                .expect("read cgroup root")
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .any(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.starts_with(&cancelled_prefix))
                });
            if !present {
                cleaned = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(cleaned, "a cancelled launch must not leak its cgroup leaf");
        kill_group_on_drop.0 = None;
    }

    #[tokio::test]
    async fn drain_pipe_tailed_handles_multibyte_utf8_across_line_cap() {
        // 399 ASCII bytes + a 3-byte UTF-8 char straddles byte index 400 (LOG_STDERR_LINE_MAX).
        let mut line = "a".repeat(LOG_STDERR_LINE_MAX - 1);
        line.push('\u{2014}'); // 3-byte em-dash (bytes 399..402)
        line.push_str("tail\n");

        let counter = Arc::new(AtomicU64::new(0));
        let tail = Some(Arc::new(LogTail::new(vec![])));
        let reader = std::io::Cursor::new(line.into_bytes());
        let handle = tokio::spawn(drain_pipe_tailed(
            reader,
            counter,
            tail,
            "tenant-utf8".to_string(),
        ));
        handle
            .await
            .expect("drain_pipe_tailed must not panic on multi-byte UTF-8 boundary");
    }
}
