//! `workerd test` config-load check — the shared "will this config
//! even start" verdict used by both apply-time preflight (of-host,
//! before any serialized DO drain) and deploy-time preflight
//! (of-local, before publish). ONE classifier: the verdict rules
//! below were verified against workerd 1.20260916.1 and must not
//! drift between call sites.
//!
//! ISOLATION CONTRACT (W1-r3 P0 — a failed check must behave like
//! the config was never executed):
//!
//! - **No tenant code runs.** `workerd test <config> <filter>` runs
//!   every matched worker's `test()` handler — arbitrary tenant code
//!   with live bindings. The check always passes a service glob that
//!   matches nothing (`NO_TESTS_FILTER`): every service is still
//!   compiled/instantiated (missing modules, embeds and entrypoints
//!   still fail the load), but no `test` handler is invoked —
//!   verified empirically against 1.20260916.1.
//! - **No live state is touched.** `workerd test` instantiates each
//!   `disk` service AND opens `durableObjectStorage` localDisk at
//!   load — a bare `workerd test` on the serving config CREATES
//!   `<doStorageDir>/<wid>/<uniqueKey>/metadata.sqlite` in the live
//!   generation's directories (that is what emptied the P3c-2
//!   restore class dir and reset its counter). [`isolated_variant`]
//!   therefore rewrites every `disk = (path = "…")` to a fresh empty
//!   scratch dir, and every `unix:` socket to an auto-assigned
//!   loopback port — the twin contains no live path.
//! - **No live service is dialed.** Every declared external service
//!   is overridden to a refuse address (`127.0.0.1:1`); nothing is
//!   dialed under the no-test filter, but the real D1/queue/etc.
//!   addresses never reach the child at all.
//!
//! Verdict rules: a loadable config with no matching tests exits 1
//! printing the `No tests found!` / `Tests failed!` sentinels (both
//! still appear under a non-matching filter — verified). STREAM
//! SPLIT, verified on 1.20260916.1: with `structuredLogging = true`
//! (every OF render), `No tests found!` and warnings go to
//! **stdout** while `Tests failed!` and load errors go to stderr;
//! with plain logging everything lands on stderr — the verdict
//! therefore reads BOTH streams. Acceptance requires exit code 0, or
//! exit code exactly 1 AND ≥1 `No tests found!` line AND every
//! nonblank line on both streams benign. Any other line (missing
//! module/embed, parse error, workerd warning) rejects, as does a
//! silent non-zero exit, a non-1 code (signals/crashes), or a
//! stream over STDERR_CAP.
//! The verdict is computed on the FULL stderr — truncation applies
//! only to the returned detail, so an early real error can never be
//! tail-cut into a false pass. A tenant forging a sentinel via
//! top-level `console.error` still cannot pass: any real load
//! failure emits a non-benign diagnostic, and a silently-failed load
//! requires a code-1 exit — a path that does not exist without a
//! diagnostic. Top-level module code still runs (loading IS module
//! evaluation) but cannot do I/O, dial out, or touch storage.
//!
//! - **Same process isolation as the live launch.** Because module
//!   top levels are evaluated, the child gets the launcher's
//!   isolation via [`crate::isolation`] ([`CheckIsolation`]): cleared
//!   environment plus the launch allowlist, the tenant uid/gid drop,
//!   `RLIMIT_CORE = 0`, `no_new_privs` and `dumpable = 0`. A host that
//!   requires isolation but supplies no identity is rejected before
//!   any spawn (fail closed).

use crate::isolation::ProcessIdentity;
use crate::ExternalAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Hard bound on one check — workerd loads these configs in well
/// under a second; 15 s covers pathological module graphs.
const CHECK_TIMEOUT: Duration = Duration::from_secs(15);

/// MIG-8: process-wide bound on concurrent `workerd test` children —
/// each maps a full config + module graph into memory; unbounded
/// parallel checks (many tenants preflighting at once) would be an
/// unaccounted memory/CPU spike on the pod. Excess callers queue
/// inside the caller's `timeout` budget, then fail closed.
const MAX_CONCURRENT_CHECKS: usize = 4;
static CHECKS_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// Process isolation for one check child — the launcher's isolation
/// (see [`crate::isolation`]) applied to `workerd test`.
///
/// `Default` is the deploy-time/dev shape: no identity change, the
/// caller's environment inherited (core dumps, `no_new_privs` and
/// `dumpable` are still locked down). of-host's apply-time preflight
/// passes the tenant's live-launch identity and environment.
#[derive(Clone, Debug, Default)]
pub struct CheckIsolation {
    /// The host runs with per-tenant isolation: a missing `identity`
    /// rejects the check before any spawn (fail closed).
    pub required: bool,
    /// uid/gid the child drops to — the same identity the live launch
    /// uses. `Some` on a non-root host rejects (cannot be applied).
    pub identity: Option<ProcessIdentity>,
    /// Kernel-enforced rlimits the check child gets before exec. The
    /// default is the platform baseline; of-host passes the live
    /// launch's configured values so the two executions cannot drift.
    pub rlimits: crate::isolation::ProcessRlimits,
    /// `Some`: the child environment is cleared and set to exactly
    /// these pairs (the live launch allowlist). `None`: inherit.
    pub env: Option<Vec<(String, String)>>,
}

/// Typed failure classification — `detail` is the bounded sanitized
/// diagnostic (already redacted); `kind` is the stable outcome label
/// metrics and structured logs pivot on (never parsed from text).
#[derive(Clone, Debug)]
pub struct CheckFailure {
    /// Stable outcome class.
    pub kind: CheckKind,
    /// Bounded sanitized diagnostic.
    pub detail: String,
}

/// Stable outcome classes for one check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckKind {
    /// workerd refused the config (load error, unexplained exit,
    /// unverifiable output) or spawn/wait failed.
    Rejected,
    /// The child exceeded the caller's timeout and was killed.
    Timeout,
    /// The global concurrency bound could not admit the check inside
    /// the caller's timeout budget.
    AdmissionTimeout,
    /// MIG-9: the caller's cancel flag was set while the child was
    /// running — the process group was SIGKILLed and reaped before
    /// the verdict returned. Never a config verdict; the caller
    /// (actor stop/supersede) abandons the result.
    Cancelled,
}

impl CheckFailure {
    fn rejected(detail: impl Into<String>) -> Self {
        Self {
            kind: CheckKind::Rejected,
            detail: detail.into(),
        }
    }
    fn timeout() -> Self {
        Self {
            kind: CheckKind::Timeout,
            detail: "check timeout".into(),
        }
    }
    fn admission_timeout() -> Self {
        Self {
            kind: CheckKind::AdmissionTimeout,
            detail: "preflight admission timeout (concurrency bound)".into(),
        }
    }
    fn cancelled() -> Self {
        Self {
            kind: CheckKind::Cancelled,
            detail: "preflight cancelled (child group killed)".into(),
        }
    }
}

/// RAII slot in the global bound — release on every exit path.
struct CheckPermit;
impl Drop for CheckPermit {
    fn drop(&mut self) {
        CHECKS_IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Take a slot in the global bound; at most `deadline` is spent
/// waiting so queueing can never stall a launch path indefinitely.
fn admit_check(deadline: Instant) -> Result<CheckPermit, CheckFailure> {
    loop {
        let n = CHECKS_IN_FLIGHT.load(Ordering::SeqCst);
        if n < MAX_CONCURRENT_CHECKS
            && CHECKS_IN_FLIGHT
                .compare_exchange_weak(n, n + 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            return Ok(CheckPermit);
        }
        if Instant::now() >= deadline {
            return Err(CheckFailure::admission_timeout());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Kill the check child AND its group — `process_group(0)` at spawn
/// made the child a group leader, so `kill(-pid)` reaches every
/// descendant that inherited the pipes. Falls back to a direct kill
/// off unix.
fn kill_check_child(child: &mut std::process::Child) {
    #[cfg(unix)]
    // SAFETY: kill(2) with a negative pid signals the process group led by that pid; the child was spawned as a group leader. The return value is deliberately ignored (the group may already be gone); the direct `child.kill()` below is the fallback.
    unsafe {
        libc::kill(-(child.id() as i32), libc::SIGKILL);
    }
    let _ = child.kill();
}

/// Cap on the returned stderr tail (chars).
const TAIL_CAP: usize = 4 * 1024;

/// MIG-1: cap on the FIRST non-benign line preserved in the detail —
/// the load error is what the operator needs, not just the sentinel
/// tail. Bounded separately so a huge first line cannot crowd the
/// tail out entirely.
const HEAD_CAP: usize = 1024;

/// Hard cap on the stderr collected for the verdict — past this the
/// output cannot be classified safely, so the check fails closed.
const STDERR_CAP: usize = 256 * 1024;

/// Service glob matching nothing — `workerd test` still loads every
/// service but runs zero `test()` handlers.
pub const NO_TESTS_FILTER: &str = "__of_preflight_no_tests__";

/// Refuse endpoint every external service is overridden to.
const CHECK_EXTERNAL_ADDR: &str = "127.0.0.1:1";

/// stderr lines a successful load may still print — the sentinels
/// appear bare (`workerd/server/server.c++:NNNN: error: No tests
/// found!` + `Tests failed!`) or inside JSON log records
/// (`"message":"Tests failed!"`), so match by content.
fn benign(line: &str) -> bool {
    line.contains("No tests found!") || line.contains("Tests failed!")
}

/// Produce the isolated variant of a rendered config for the check:
/// every `unix:` socket address becomes an auto-assigned loopback
/// port (the live generation's socket files are never touched and
/// unix-bind restrictions don't apply), and every
/// `disk = (path = "…")` service — the `do-storage-<wid>` localDisk
/// targets — is repointed at a fresh empty `scratch/disk-<i>` dir
/// (created here), so loading the config can create sqlite files
/// only inside the check's own scratch space.
///
/// The rewrites are emit-confined: socket addresses occur in the
/// `sockets` block and `socketPath` fields (external service addresses
/// travel via `--external-addr` argv), and `disk = (path =` occurs only
/// in the `do-storage-<workerId>` services (capnp.rs DO emission).
/// Tenant binding values are neither rewritten nor rejected: they may
/// contain any text, including a `unix:` prefix.
pub fn isolated_variant(text: &str, scratch: &Path) -> Result<String, std::io::Error> {
    // Twin paths must be ABSOLUTE: the check runs with cwd = the
    // config's dir, so a relative scratch would resolve to
    // <cfgdir>/<scratch> — wrong tree (and possibly inside the
    // tenant root). Canonicalize up front; fail if it can't resolve.
    std::fs::create_dir_all(scratch)?;
    let scratch = scratch.canonicalize()?;
    let scratch = scratch.as_path();
    let text = loopback_socket_variant(text);
    let text = container_socket_variant(&text);
    let out = rewrite_disks_to(&text, scratch)?;
    const MARK: &str = "disk = (path = \"";
    // Format-drift guard: if the emit ever stops matching
    // `disk = (path = "` (field reorder, spacing), the rewrite above
    // silently leaves a LIVE path in the twin — the check would then
    // touch the serving generation's storage. Fail closed instead:
    // every residual `disk = (path` must point inside scratch, and
    // no unix socket address or `socketPath` may survive unrewritten.
    let scratch_prefix = format!("{}/", scratch.to_string_lossy().trim_end_matches('/'));
    let mut scan = out.as_str();
    while let Some(i) = scan.find(MARK) {
        let inner = &scan[i + MARK.len()..];
        let Some(e) = inner.find('"') else { break };
        if !inner[..e].starts_with(&scratch_prefix) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "isolated variant: unrewritten disk path",
            ));
        }
        scan = &inner[e..];
    }
    if has_unrewritten_unix_socket(&out) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "isolated variant: unrewritten unix socket",
        ));
    }
    Ok(out)
}

/// Residual guard for the socket rewriters. Scan only the places those
/// rewriters own: the `sockets = [` block and the emitted `address` /
/// `socketPath` structural fields. Tenant-controlled binding values are
/// emitted into the same config text and may legitimately contain a
/// `unix:` prefix (for example `SOCKET=unix:/run/app.sock`), so a global
/// `"unix:` scan would reject a valid config.
fn has_unrewritten_unix_socket(text: &str) -> bool {
    const BLOCK_START: &str = "  sockets = [\n";
    const BLOCK_END: &str = "  ],\n";
    if let Some(start) = text.find(BLOCK_START) {
        let after = &text[start + BLOCK_START.len()..];
        match after.find(BLOCK_END) {
            Some(end_rel) => {
                if after[..end_rel].contains("\"unix:") {
                    return true;
                }
            }
            // Unterminated block: format drift or truncation. Fail
            // closed on anything left in the remainder.
            None if after.contains("\"unix:") => return true,
            None => {}
        }
    }
    // Structural forms cannot collide with tenant values: capnp_text
    // escapes embedded quotes, so a var/json value cannot produce the
    // unescaped sequence `= "unix:`.
    text.contains("address = \"unix:") || text.contains("socketPath = \"unix:")
}

/// The container engine's Docker endpoint is not a listener socket, but it is
/// still a live host resource. workerd does not connect to it during a pure
/// config load, yet the twin must not retain a path that could reach the
/// per-tenant agent if that upstream behavior ever changes. Replace the
/// emit-confined `socketPath = "unix:..."` value with the same intentionally
/// unresolvable designator workerd's own unit tests use.
fn container_socket_variant(text: &str) -> String {
    const MARK: &str = "socketPath = \"unix:";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(MARK) {
        out.push_str(&rest[..i]);
        let inner = &rest[i..];
        let Some(e) = inner.find("\",") else {
            break;
        };
        out.push_str("socketPath = \"docker-addr\"");
        rest = &inner[e + 1..];
    }
    out.push_str(rest);
    out
}

/// Shared `disk = (path = "\u{2026}")` rewriter — every disk service path is
/// repointed at a fresh empty `scratch/disk-<i>` dir (created here).
/// Caller holds the format-drift guard (residual paths must resolve
/// inside scratch).
fn rewrite_disks_to(text: &str, scratch: &Path) -> Result<String, std::io::Error> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut n = 0usize;
    const MARK: &str = "disk = (path = \"";
    while let Some(i) = rest.find(MARK) {
        out.push_str(&rest[..i + MARK.len()]);
        let inner = &rest[i + MARK.len()..];
        let Some(e) = inner.find('"') else {
            out.push_str(inner);
            rest = "";
            break;
        };
        let dir = scratch.join(format!("disk-{n}"));
        std::fs::create_dir_all(&dir)?;
        out.push_str(&dir.to_string_lossy());
        n += 1;
        rest = &inner[e..];
    }
    out.push_str(rest);
    Ok(out)
}

/// MIG-13: the prewarm twin of a serving config — the generation
/// spawned while the OLD generation still serves. Identical to the
/// final config except:
///
/// - every `disk = (path = "\u{2026}")` service (the `do-storage-<wid>`
///   localDisk targets AND any other disk service) is repointed at a
///   fresh empty `scratch/disk-<i>` dir. workerd opens
///   `durableObjectStorage` localDisk EAGERLY at config load and runs
///   its alarm scheduler autonomously (verified on 1.20260916.1 —
///   `metadata.sqlite` + WAL/SHM are created and held open with zero
///   requests, and a second process on the same dirs double-fires
///   pending alarms). Pointing the warm process at scratch dirs is
///   what keeps the DO single-writer invariant while startup, listen
///   and module compilation overlap the old generation's serving.
/// - the `of-switch` marker socket is REMOVED — it exists only in
///   the final config, so its `listen` control event after the
///   `--watch` reload is the deterministic "real-storage config
///   applied" signal the supervisor waits on before install.
///
/// Unlike [`isolated_variant`], sockets are NOT rewritten: the twin
/// binds the generation's real unix sockets (per-generation sock dir,
/// no collision with the old generation) so readiness and the
/// `of-waituntil` module-warm fan-out exercise the exact surface the
/// generation will serve on.
///
/// Returns `(text, marker_stripped)` — `marker_stripped == false`
/// means the render predates MIG-13 and the supervisor must fall back
/// to the classic serialized launch (no swap-completion signal).
pub fn prewarm_variant(text: &str, scratch: &Path) -> Result<(String, bool), std::io::Error> {
    std::fs::create_dir_all(scratch)?;
    let scratch = scratch.canonicalize()?;
    let scratch = scratch.as_path();
    let (text, marker_stripped) = strip_marker_socket(text);
    let out = rewrite_disks_to(&text, scratch)?;
    // Same fail-closed guard as the isolated variant: every residual
    // `disk = (path` must point inside scratch — a format drift can
    // never let the warm process touch the live generation's storage.
    const MARK: &str = "disk = (path = \"";
    let scratch_prefix = format!("{}/", scratch.to_string_lossy().trim_end_matches('/'));
    let mut scan = out.as_str();
    while let Some(i) = scan.find(MARK) {
        let inner = &scan[i + MARK.len()..];
        let Some(e) = inner.find('"') else { break };
        if !inner[..e].starts_with(&scratch_prefix) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "prewarm variant: unrewritten disk path",
            ));
        }
        scan = &inner[e..];
    }
    Ok((out, marker_stripped))
}

/// Remove the `of-switch` socket line from the `sockets` block —
/// the bool reports whether the marker was found and removed.
/// Emit-confined like the disk rewrite: `of-switch` occurs only as
/// the marker socket name inside the sockets block (capnp.rs emit).
fn strip_marker_socket(text: &str) -> (std::borrow::Cow<'_, str>, bool) {
    const BLOCK_START: &str = "  sockets = [\n";
    const BLOCK_END: &str = "  ],\n";
    let Some(start) = text.find(BLOCK_START) else {
        return (std::borrow::Cow::Borrowed(text), false);
    };
    let Some(end_rel) = text[start..].find(BLOCK_END) else {
        return (std::borrow::Cow::Borrowed(text), false);
    };
    let end = start + end_rel;
    let block = &text[start..end];
    let key = format!("name = \"{}\"", crate::capnp::SWITCH_MARKER_SOCKET);
    let mut found = false;
    let mut kept = String::with_capacity(block.len());
    for line in block.split_inclusive('\n') {
        if line.contains(&key) && line.contains("address = ") {
            found = true;
            continue;
        }
        kept.push_str(line);
    }
    if !found {
        return (std::borrow::Cow::Borrowed(text), false);
    }
    let mut out = String::with_capacity(text.len());
    out.push_str(&text[..start]);
    out.push_str(&kept);
    out.push_str(&text[end..]);
    (std::borrow::Cow::Owned(out), true)
}

/// `unix:` socket addresses → `127.0.0.1:0`, confined to the
/// `sockets` block.
fn loopback_socket_variant(text: &str) -> String {
    const BLOCK_START: &str = "  sockets = [\n";
    const BLOCK_END: &str = "  ],\n";
    let Some(start) = text.find(BLOCK_START) else {
        return text.to_string();
    };
    let after = &text[start + BLOCK_START.len()..];
    let Some(end_rel) = after.find(BLOCK_END) else {
        return text.to_string();
    };
    let block = &after[..end_rel];
    let mut out = String::with_capacity(text.len());
    out.push_str(&text[..start + BLOCK_START.len()]);
    let mut rest = block;
    while let Some(i) = rest.find("\"unix:") {
        out.push_str(&rest[..i + 1]);
        let inner = &rest[i + 1..];
        let Some(e) = inner.find('"') else { break };
        out.push_str("127.0.0.1:0");
        rest = &inner[e..];
    }
    out.push_str(rest);
    out.push_str(&after[end_rel..]);
    out
}

/// MIG-13-r5: every `unix:` bind path declared inside the `sockets`
/// block of a rendered config. Emit-confined the same way
/// `loopback_socket_variant`/`strip_marker_socket` are: `unix:` only
/// ever appears there as a socket address — external service
/// addresses travel via `--external-addr` argv, never the config
/// text. The supervisor's swap pre-clear unlinks exactly this set
/// before the watched live-config rewrite (the execve'd image
/// re-binds each declared path and kj never unlinks a stale
/// pathname — e2e24 EADDRINUSE): never anything the render did not
/// declare, and the caller additionally refuses any path outside the
/// generation's own sock dir.
pub fn unix_socket_bind_paths(text: &str) -> Vec<PathBuf> {
    const BLOCK_START: &str = "  sockets = [\n";
    const BLOCK_END: &str = "  ],\n";
    let Some(start) = text.find(BLOCK_START) else {
        return Vec::new();
    };
    let after = &text[start + BLOCK_START.len()..];
    let Some(end_rel) = after.find(BLOCK_END) else {
        return Vec::new();
    };
    let block = &after[..end_rel];
    let mut paths = Vec::new();
    let mut rest = block;
    while let Some(i) = rest.find("\"unix:") {
        let inner = &rest[i + "\"unix:".len()..];
        let Some(e) = inner.find('"') else {
            break;
        };
        paths.push(PathBuf::from(&inner[..e]));
        rest = &inner[e..];
    }
    paths
}

/// Run the bounded, isolated check. `external_addrs` supplies only
/// the service NAMES to override — every one is repointed at the
/// refuse endpoint, the real addresses are never passed to the
/// child. `needles` are values that must never leak into the
/// returned detail (secret/var values) — every nonempty needle is
/// redacted to `***` regardless of length.
pub fn check_workerd_loads(
    binary: &Path,
    config: &Path,
    external_addrs: &[ExternalAddr],
    extra_args: &[String],
    needles: &[String],
) -> Result<(), String> {
    check_workerd_loads_bounded(
        binary,
        config,
        external_addrs,
        extra_args,
        needles,
        &CheckIsolation::default(),
        CHECK_TIMEOUT,
    )
    .map_err(|f| f.detail)
}

/// Typed variant of [`check_workerd_loads`]: the SAME classifier with
/// a caller-chosen `timeout` (also the admission queue's budget — a
/// check may never spend longer than `timeout` queued + running) and
/// a [`CheckFailure`] outcome the caller can count/log without
/// string-matching the detail.
pub fn check_workerd_loads_bounded(
    binary: &Path,
    config: &Path,
    external_addrs: &[ExternalAddr],
    extra_args: &[String],
    needles: &[String],
    isolation: &CheckIsolation,
    timeout: Duration,
) -> Result<(), CheckFailure> {
    run_check(
        binary,
        config,
        external_addrs,
        extra_args,
        needles,
        isolation,
        timeout,
        None,
    )
}

/// MIG-9: cancellable variant of [`check_workerd_loads_bounded`] for
/// callers that run the check OFF an actor thread (of-host launch
/// preflight). `cancel` is polled on the same 25 ms tick as the child
/// wait loop — when set, the whole process group is SIGKILLed and
/// reaped before the verdict returns, so a stop/supersede never
/// leaves a `workerd test` orphan running to the natural deadline.
/// The check still owns the child end-to-end inside this call: a
/// detached caller may forget the result without leaking a process.
#[allow(clippy::too_many_arguments)]
pub fn check_workerd_loads_cancellable(
    binary: &Path,
    config: &Path,
    external_addrs: &[ExternalAddr],
    extra_args: &[String],
    needles: &[String],
    isolation: &CheckIsolation,
    timeout: Duration,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<(), CheckFailure> {
    run_check(
        binary,
        config,
        external_addrs,
        extra_args,
        needles,
        isolation,
        timeout,
        Some(cancel),
    )
}

#[allow(clippy::too_many_arguments)]
fn run_check(
    binary: &Path,
    config: &Path,
    external_addrs: &[ExternalAddr],
    extra_args: &[String],
    needles: &[String],
    isolation: &CheckIsolation,
    timeout: Duration,
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> Result<(), CheckFailure> {
    use std::io::Read;
    #[cfg(unix)]
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    // Fail closed BEFORE admission/spawn: an isolating host that lost
    // the tenant identity, or an identity this host cannot apply,
    // never runs the check with host credentials.
    if isolation.required && isolation.identity.is_none() {
        return Err(CheckFailure::rejected(
            "preflight isolation required but no tenant identity supplied",
        ));
    }
    if let Err(e) = crate::isolation::ensure_can_apply(isolation.identity) {
        return Err(CheckFailure::rejected(format!("preflight isolation: {e}")));
    }

    // MIG-8: ONE deadline covers admission + execution — queueing can
    // never extend the bound past the caller's timeout.
    let deadline = Instant::now() + timeout;
    let _permit = admit_check(deadline)?;

    let mut cmd = Command::new(binary);
    cmd.arg("test").arg(config).arg(NO_TESTS_FILTER);
    for a in external_addrs {
        cmd.arg(format!(
            "--external-addr={}={CHECK_EXTERNAL_ADDR}",
            a.service
        ));
    }
    // `socketDir` and `embed` paths are relative to the config's own
    // directory by OF convention — run the check from there.
    if let Some(dir) = config.parent() {
        cmd.current_dir(dir);
    }
    cmd.args(extra_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // MIG-8: own process group — the timeout path kills the GROUP so
    // anything the child forked (a wrapper's `sleep`, a workerd
    // subprocess) cannot hold the drained pipes open past the
    // deadline and strand the launch path.
    #[cfg(unix)]
    cmd.process_group(0);
    // The launcher's isolation (shared helper — cannot drift from
    // of-host's live launch): env allowlist + uid/gid drop,
    // RLIMIT_CORE=0, no_new_privs, dumpable=0.
    if let Some(env) = &isolation.env {
        crate::isolation::apply_env(&mut cmd, env.iter().map(|(k, v)| (k, v)));
    }
    // The child runs from the config's directory, so an inherited
    // `PWD` names a different directory. workerd's kj filesystem layer
    // logs a "PWD environment variable doesn't match current
    // directory" record for that mismatch, which the verdict would
    // reject as non-benign output. Drop it (after the allowlist is
    // applied) so kj falls back to getcwd().
    if config.parent().is_some() {
        cmd.env_remove("PWD");
    }
    #[cfg(unix)]
    crate::isolation::apply_pre_exec_with_rlimits(&mut cmd, isolation.identity, isolation.rlimits);
    let mut child = cmd
        .spawn()
        .map_err(|e| CheckFailure::rejected(format!("spawn: {e}")))?;
    // Drain BOTH streams concurrently — a full pipe would deadlock
    // the bounded wait, and under `structuredLogging = true` (every
    // OF render) `No tests found!`/warnings live on stdout while
    // `Tests failed!`/load errors live on stderr. Bounded at
    // STDERR_CAP each: past the cap keep draining (discarding) so the
    // child cannot wedge on a full pipe, but mark the stream
    // unverifiable and reject.
    fn drain_stream(
        pipe: Option<impl Read + Send + 'static>,
    ) -> std::thread::JoinHandle<Result<String, ()>> {
        std::thread::spawn(move || {
            let mut buf = Vec::with_capacity(4096);
            if let Some(mut pipe) = pipe {
                let mut chunk = [0u8; 8192];
                let mut overflow = false;
                loop {
                    match pipe.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if !overflow {
                                buf.extend_from_slice(&chunk[..n]);
                                if buf.len() > STDERR_CAP {
                                    overflow = true;
                                    buf.clear();
                                }
                            }
                        }
                    }
                }
                if overflow {
                    return Err(());
                }
            }
            Ok(String::from_utf8_lossy(&buf).into_owned())
        })
    }
    let out_drain = drain_stream(child.stdout.take());
    let err_drain = drain_stream(child.stderr.take());
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if cancel
                    .as_ref()
                    .is_some_and(|c| c.load(std::sync::atomic::Ordering::SeqCst))
                {
                    kill_check_child(&mut child);
                    let _ = child.wait();
                    let _ = out_drain.join();
                    let _ = err_drain.join();
                    return Err(CheckFailure::cancelled());
                }
                if Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(25));
                    continue;
                }
                kill_check_child(&mut child);
                let _ = child.wait();
                let _ = out_drain.join();
                let _ = err_drain.join();
                return Err(CheckFailure::timeout());
            }
            Err(e) => {
                kill_check_child(&mut child);
                let _ = child.wait();
                let _ = out_drain.join();
                let _ = err_drain.join();
                return Err(CheckFailure::rejected(format!("wait: {e}")));
            }
        }
    };
    let stdout = match out_drain.join() {
        Ok(Ok(s)) => s,
        _ => return Err(CheckFailure::rejected("stdout exceeds 256 KiB cap")),
    };
    let stderr = match err_drain.join() {
        Ok(Ok(s)) => s,
        _ => return Err(CheckFailure::rejected("stderr exceeds 256 KiB cap")),
    };
    // Verdict on the COMPLETE output of both streams — a real error
    // can never be truncated into a pass; the tail cap shapes only
    // the detail. stdout first so stderr's load diagnostics (the
    // actionable part) survive the tail.
    let all = format!("{stdout}{stderr}");
    let has_sentinel = all.lines().any(|l| l.contains("No tests found!"));
    let all_benign = all
        .lines()
        .map(str::trim)
        .all(|l| l.is_empty() || benign(l));
    if status.success() || (status.code() == Some(1) && has_sentinel && all_benign) {
        Ok(())
    } else {
        // MIG-1: the detail leads with the FIRST non-benign line — the
        // actual load failure — followed by the bounded tail. A tail-
        // only detail showed operators `Tests failed!`/`No tests
        // found!` sentinels while the real error scrolled out of view.
        let tail = sanitize_tail(&all, needles);
        let detail = match all
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !benign(l))
        {
            Some(first) => {
                let head = sanitize_tail(first, needles);
                let head = if head.len() > HEAD_CAP {
                    let mut end = HEAD_CAP;
                    while end > 0 && !head.is_char_boundary(end) {
                        end -= 1;
                    }
                    format!("{}…", &head[..end])
                } else {
                    head
                };
                format!("{head}\n(tail) {tail}")
            }
            None => tail,
        };
        Err(CheckFailure::rejected(detail))
    }
}

/// Control-char strip + needle redact + bounded tail — the same
/// treatment of-host's `LogTail` gives child stderr. Redaction
/// applies to EVERY nonempty needle (any length) — a short secret
/// must not pass through unredacted.
fn sanitize_tail(raw: &str, needles: &[String]) -> String {
    let mut clean = String::with_capacity(raw.len().min(TAIL_CAP * 2));
    for ch in raw.chars() {
        if ch == '\n' || ch == '\t' || (!ch.is_control() && ch != '\u{7f}') {
            clean.push(ch);
        } else {
            clean.push('.');
        }
    }
    for needle in needles.iter().filter(|n| !n.is_empty()) {
        if clean.contains(needle.as_str()) {
            clean = clean.replace(needle.as_str(), "***");
        }
    }
    // Last TAIL_CAP chars on a char boundary.
    if clean.len() > TAIL_CAP {
        let mut start = clean.len() - TAIL_CAP;
        while start < clean.len() && !clean.is_char_boundary(start) {
            start += 1;
        }
        clean.drain(..start);
    }
    clean
}

#[cfg(test)]
mod tests;
