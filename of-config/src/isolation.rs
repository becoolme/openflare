//! Process isolation shared by every spawn that evaluates tenant code.
//!
//! The live launcher (of-host `ProcessWorkerdLauncher`) and the
//! `workerd test` load check ([`crate::check`]) both run tenant module
//! code — the check evaluates every module's top level. They apply the
//! SAME child-side isolation through this module so the two paths
//! cannot drift:
//!
//! - [`apply_env`]: the environment is cleared, then populated only
//!   from the caller's explicit allowlist — nothing is inherited.
//! - [`apply_pre_exec`]: in the forked child, before exec —
//!   `setgroups(0)` → `setgid` → `setuid` to the tenant identity (when
//!   one is supplied), conservative file-descriptor/process/file-size
//!   rlimits, `RLIMIT_CORE = 0` always, and on Linux
//!   `PR_SET_NO_NEW_PRIVS` + `PR_SET_DUMPABLE = 0`. Any failure aborts
//!   the exec: the child never runs with host privileges.
//! - [`ensure_can_apply`]: the parent-side precondition — dropping to a
//!   uid/gid needs euid 0; when it is missing the spawn is refused
//!   instead of silently running the child as the host.

use std::ffi::OsStr;
use std::process::Command;

/// Per-tenant process identity — the uid/gid the child drops to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessIdentity {
    /// Real/effective uid of the child process.
    pub uid: u32,
    /// Real/effective gid (supplementary groups are cleared).
    pub gid: u32,
}

/// OS resource limits applied in the forked child before exec.
///
/// A `None` axis leaves that axis inherited. Otherwise both the soft
/// and hard limit are set to the requested value, capped at the hard
/// limit the child already inherited: this code never raises a hard
/// limit, so a container or parent supervisor can always impose a
/// tighter ceiling. `RLIMIT_NPROC` is per real uid on Linux, so it is
/// applied only together with a per-tenant [`ProcessIdentity`]: in
/// shared-uid mode the counter would include the host and every other
/// tenant, turning a per-tenant cap into a cross-tenant starvation
/// vector, so that axis stays inherited there.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessRlimits {
    /// `RLIMIT_NOFILE` — maximum open file descriptor number + 1.
    pub max_open_files: Option<u64>,
    /// `RLIMIT_NPROC` — maximum processes/threads for the real uid.
    pub max_processes: Option<u64>,
    /// `RLIMIT_FSIZE` — maximum bytes written to one file.
    pub max_file_size_bytes: Option<u64>,
}

/// Default open-file cap for tenant runtimes.
pub const DEFAULT_RLIMIT_NOFILE: u64 = 4096;
/// Default process/thread cap for one tenant uid.
pub const DEFAULT_RLIMIT_NPROC: u64 = 4096;
/// Default single-file size cap (4 GiB).
pub const DEFAULT_RLIMIT_FSIZE_BYTES: u64 = 4 * 1024 * 1024 * 1024;

impl ProcessRlimits {
    /// Conservative defaults for a tenant runtime. Operators can tune
    /// or disable axes through the host configuration; disable only
    /// after replacing the protection with an equivalently strong one.
    pub const PLATFORM_DEFAULT: Self = Self {
        max_open_files: Some(DEFAULT_RLIMIT_NOFILE),
        max_processes: Some(DEFAULT_RLIMIT_NPROC),
        max_file_size_bytes: Some(DEFAULT_RLIMIT_FSIZE_BYTES),
    };

    /// Leave every axis inherited (core dumps are still always off).
    pub const INHERITED: Self = Self {
        max_open_files: None,
        max_processes: None,
        max_file_size_bytes: None,
    };
}

impl Default for ProcessRlimits {
    fn default() -> Self {
        Self::PLATFORM_DEFAULT
    }
}

/// Error text when an identity is demanded on a host that cannot apply
/// it (euid != 0).
pub const REQUIRES_ROOT: &str = "tenant isolation requires euid 0 to apply uid/gid";

/// Parent-side precondition for [`apply_pre_exec`] with an identity:
/// `setgroups`/`setgid`/`setuid` need euid 0. Fail closed — callers
/// refuse the spawn on `Err`.
pub fn ensure_can_apply(identity: Option<ProcessIdentity>) -> Result<(), &'static str> {
    #[cfg(unix)]
    {
        // SAFETY: geteuid(2) has no preconditions and cannot fail.
        if identity.is_some() && unsafe { libc::geteuid() } != 0 {
            return Err(REQUIRES_ROOT);
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        match identity {
            Some(_) => Err(REQUIRES_ROOT),
            None => Ok(()),
        }
    }
}

/// Clear the child environment, then set exactly `env`.
pub fn apply_env<I, K, V>(cmd: &mut Command, env: I)
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<OsStr>,
    V: AsRef<OsStr>,
{
    cmd.env_clear();
    for (name, value) in env {
        cmd.env(name, value);
    }
}

/// Register the child-side privilege drop (see module docs). Hooks
/// registered on `cmd` before this call run before it; hooks registered
/// after run after the drop (with the reduced credentials).
#[cfg(unix)]
pub fn apply_pre_exec(cmd: &mut Command, identity: Option<ProcessIdentity>) {
    apply_pre_exec_with_rlimits(cmd, identity, ProcessRlimits::PLATFORM_DEFAULT);
}

/// [`apply_pre_exec`] with an explicit rlimit set. The launcher passes
/// the host-configured values through this entry point; the default
/// wrapper keeps every other tenant-code spawn on the platform
/// baseline instead of inheriting an unbounded environment.
#[cfg(unix)]
pub fn apply_pre_exec_with_rlimits(
    cmd: &mut Command,
    identity: Option<ProcessIdentity>,
    rlimits: ProcessRlimits,
) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the hook runs only async-signal-safe libc calls
    // (setgroups/setgid/setuid/getrlimit/setrlimit/prctl) on captured POD values,
    // allocates nothing, and reports failure as io::Error, which aborts
    // the exec.
    unsafe {
        cmd.pre_exec(move || drop_privileges(identity, rlimits));
    }
}

/// [`apply_env`] + [`apply_pre_exec`] — the full isolation in one call.
#[cfg(unix)]
pub fn apply<I, K, V>(cmd: &mut Command, identity: Option<ProcessIdentity>, env: I)
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<OsStr>,
    V: AsRef<OsStr>,
{
    apply_with_rlimits(cmd, identity, env, ProcessRlimits::PLATFORM_DEFAULT);
}

/// [`apply_env`] + [`apply_pre_exec_with_rlimits`] — the full
/// configured isolation in one call.
#[cfg(unix)]
pub fn apply_with_rlimits<I, K, V>(
    cmd: &mut Command,
    identity: Option<ProcessIdentity>,
    env: I,
    rlimits: ProcessRlimits,
) where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<OsStr>,
    V: AsRef<OsStr>,
{
    apply_env(cmd, env);
    apply_pre_exec_with_rlimits(cmd, identity, rlimits);
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
type RlimitResource = libc::c_uint;
#[cfg(all(target_os = "linux", target_env = "musl"))]
type RlimitResource = libc::c_int;
#[cfg(all(target_os = "linux", target_env = "uclibc"))]
type RlimitResource = libc::c_ulong;
#[cfg(all(unix, not(target_os = "linux")))]
type RlimitResource = libc::c_int;

/// Set one rlimit axis to `requested`, never above the inherited hard
/// limit. Runs between fork and exec: libc calls only, no allocation.
#[cfg(unix)]
fn set_capped_rlimit(resource: RlimitResource, requested: u64) -> std::io::Result<()> {
    use std::io;
    // SAFETY: `current` is a stack rlimit struct passed to getrlimit and
    // initialized by the kernel before use; both return values are checked.
    unsafe {
        let mut current = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(resource, &mut current) != 0 {
            return Err(io::Error::last_os_error());
        }
        // `rlim_t` is `u64` on every supported Unix target, so the
        // requested value needs no narrowing before the comparison.
        let hard: libc::rlim_t = if current.rlim_max == libc::RLIM_INFINITY {
            requested
        } else {
            requested.min(current.rlim_max)
        };
        let limit = libc::rlimit {
            rlim_cur: hard,
            rlim_max: hard,
        };
        if libc::setrlimit(resource, &limit) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// The child-side half. Runs between fork and exec: async-signal-safe
/// calls only, no allocation.
#[cfg(unix)]
fn drop_privileges(
    identity: Option<ProcessIdentity>,
    rlimits: ProcessRlimits,
) -> std::io::Result<()> {
    use std::io;
    // SAFETY: plain libc syscalls on integer arguments / a stack
    // rlimit; every return value is checked.
    unsafe {
        if let Some(id) = identity {
            // Clear all supplementary groups before dropping GID/UID.
            if libc::setgroups(0, std::ptr::null()) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setgid(id.gid) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setuid(id.uid) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        // OS-level tenant caps. These are applied after the credential
        // drop and never raise an inherited hard limit; a setrlimit
        // failure aborts exec rather than silently running unbounded.
        if let Some(limit) = rlimits.max_open_files {
            set_capped_rlimit(libc::RLIMIT_NOFILE, limit)?;
        }
        // RLIMIT_NPROC counts every process of the real uid. Without a
        // per-tenant identity the child shares the host's uid, so the
        // cap would be shared by the host and all tenants; leave it
        // inherited there. Keep this after setuid: the kernel checks
        // NPROC at execve against the limit in force when setuid ran.
        if let (Some(limit), Some(_)) = (rlimits.max_processes, identity) {
            set_capped_rlimit(libc::RLIMIT_NPROC, limit)?;
        }
        if let Some(limit) = rlimits.max_file_size_bytes {
            set_capped_rlimit(libc::RLIMIT_FSIZE, limit)?;
        }
        // Disable core dumps unconditionally so tenant worker memory
        // (secrets, tokens) is never written to host disk on crash.
        let zero_core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &zero_core) != 0 {
            return Err(io::Error::last_os_error());
        }
        #[cfg(target_os = "linux")]
        {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            // dumpable=0 also blocks other same-uid processes from
            // ptrace and /proc/<pid>/environ reads.
            if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn env_is_cleared_to_allowlist() {
        std::env::set_var("OF_ISOLATION_TEST_LEAK", "host-only");
        let mut cmd = Command::new("/usr/bin/env");
        apply(&mut cmd, None, [("ONLY", "this")]);
        let out = cmd.output().expect("spawn env");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("ONLY=this"), "{text}");
        assert!(!text.contains("OF_ISOLATION_TEST_LEAK"), "{text}");
    }

    #[test]
    fn identity_on_non_root_host_is_refused() {
        // SAFETY: geteuid(2) has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: running as root, the drop would succeed");
            return;
        }
        let id = ProcessIdentity {
            uid: 65_534,
            gid: 65_534,
        };
        assert_eq!(ensure_can_apply(Some(id)), Err(REQUIRES_ROOT));
        assert_eq!(ensure_can_apply(None), Ok(()));
    }
}
