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
//!   one is supplied), `RLIMIT_CORE = 0` always, and on Linux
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
    use std::os::unix::process::CommandExt;
    // SAFETY: the hook runs only async-signal-safe libc calls
    // (setgroups/setgid/setuid/setrlimit/prctl) on captured POD values,
    // allocates nothing, and reports failure as io::Error, which aborts
    // the exec.
    unsafe {
        cmd.pre_exec(move || drop_privileges(identity));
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
    apply_env(cmd, env);
    apply_pre_exec(cmd, identity);
}

/// The child-side half. Runs between fork and exec: async-signal-safe
/// calls only, no allocation.
#[cfg(unix)]
fn drop_privileges(identity: Option<ProcessIdentity>) -> std::io::Result<()> {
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
