//! Startup orphan reaping, stale socket cleanup, and generation-dir sweep selection.

use super::*;

/// T25/L17: from the unreferenced gen dirs under a tenant's seg dir,
/// return the ones safe to delete — everything except the NEWEST
/// (kept for post-mortem diagnostics). Sort key: mtime desc, then
/// name desc so a same-mtime pair still keeps the highest gen number.
pub(super) fn select_sweep_dirs(mut unreferenced: Vec<PathBuf>) -> Vec<PathBuf> {
    unreferenced.sort_by(|a, b| {
        let key = |p: &PathBuf| {
            std::fs::metadata(p)
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH)
        };
        key(b).cmp(&key(a)).then_with(|| b.cmp(a))
    });
    unreferenced.into_iter().skip(1).collect()
}

/// T34f2/R1: startup-only orphan sweep — call ONCE at of-host boot
/// (`of-host` bin, before any tenant launch), never mid-process.
/// Rationale: a live previous generation has the exact orphan shape
/// (pidfile + alive + cmdline match) and must keep serving through
/// blue/green switches — at startup this process provably owns no
/// children, so only the dead-owner rule below is needed to keep
/// foreign instances safe.
///
/// Per `<work>/<tenant>/gen-*/workerd.pid` (`"<w_pid> <h_pid>"`):
/// `h_pid` alive → a LIVE host instance owns that workerd — never
/// touch it (covers shared roots AND would have spared gen-1 in the
/// R1 bug even if the sweep ran mid-process). `h_pid` dead → the
/// workerd's parent is gone → orphan: verify the live cmdline
/// contains the gen dir (recycled pids are never killed), then
/// SIGKILL the whole group. Unverifiable entries are left alone —
/// an orphan is safer than a wrong kill.
pub fn reap_orphaned_children(work_root: &Path) {
    let Ok(entries) = std::fs::read_dir(work_root) else {
        return;
    };
    for e in entries.flatten() {
        let seg = e.path();
        if !seg.is_dir() {
            continue;
        }
        reap_seg_dir(&seg);
    }
}

fn reap_seg_dir(seg_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(seg_dir) else {
        return;
    };
    for e in entries.flatten() {
        let dir = e.path();
        let is_gen = dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("gen-"));
        if !is_gen {
            continue;
        }
        let pidfile = dir.join("workerd.pid");
        let Ok(raw) = std::fs::read_to_string(&pidfile) else {
            continue;
        };
        match classify_pidfile(&raw, std::process::id(), crate::launch::pid_alive) {
            ReapVerdict::Clean => {
                let _ = std::fs::remove_file(&pidfile);
            }
            ReapVerdict::Spare => {}
            ReapVerdict::Verify(worker_pid) => {
                if !cmdline_contains(worker_pid, &dir) {
                    continue;
                }
                tracing::warn!(
                    pid = worker_pid,
                    gen_dir = %dir.display(),
                    "reaping orphaned workerd from dead predecessor"
                );
                crate::launch::signal_process_group(worker_pid, libc::SIGKILL);
                let _ = std::fs::remove_file(&pidfile);
            }
        }
    }
}

/// What the startup sweep may do with a `workerd.pid` file.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ReapVerdict {
    /// pidfile is stale garbage or its worker is already dead — delete.
    Clean,
    /// Leave it: unparsable, or the owning host pid is still alive
    /// (a live instance's generations are NEVER orphans).
    Spare,
    /// Owner host is dead but the worker lives — verify the cmdline
    /// against the gen dir before killing.
    Verify(u32),
}

/// Pure pidfile verdict — no ps/proc in the decision itself, so the
/// ownership rule is unit-testable end-to-end (R1: the ONLY killable
/// entry is dead-owner + live-worker).
pub(super) fn classify_pidfile(
    raw: &str,
    self_pid: u32,
    alive: impl Fn(u32) -> bool,
) -> ReapVerdict {
    let mut it = raw.split_whitespace();
    let (Some(w), Some(h)) = (it.next(), it.next()) else {
        return ReapVerdict::Spare; // old/garbled format — never guess
    };
    if it.next().is_some() {
        return ReapVerdict::Spare; // extra fields — never guess
    }
    let (Ok(worker), Ok(host)) = (w.parse::<u32>(), h.parse::<u32>()) else {
        return ReapVerdict::Spare;
    };
    if host == self_pid || alive(host) {
        return ReapVerdict::Spare; // ours or a live instance's — not an orphan
    }
    if !alive(worker) {
        return ReapVerdict::Clean;
    }
    ReapVerdict::Verify(worker)
}

/// True when process `pid`'s cmdline references `dir` — the pidfile
/// ownership check. Linux reads `/proc/<pid>/cmdline`; elsewhere
/// `ps -o command=` (macOS has no /proc). Any lookup failure returns
/// false so the reaper never kills an unverified pid.
pub(super) fn cmdline_contains(pid: u32, dir: &Path) -> bool {
    let Some(needle) = dir.as_os_str().to_str() else {
        return false;
    };
    if needle.is_empty() {
        return false;
    }
    #[cfg(target_os = "linux")]
    if let Ok(raw) = std::fs::read(format!("/proc/{pid}/cmdline")) {
        return raw
            .split(|&b| b == 0)
            .any(|a| a == needle.as_bytes() || a.starts_with(needle.as_bytes()));
    }
    let Ok(out) = std::process::Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "command="])
        .output()
    else {
        return false;
    };
    out.status.success() && String::from_utf8_lossy(&out.stdout).contains(needle)
}

/// T25/L15: remove stale unix socket FILES directly under `dir`.
/// Regular files/dirs/symlinks are untouched, nothing recurses —
/// a crashed predecessor only leaves socket inodes here.
pub(super) fn clean_stale_sockets(dir: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return; // missing/unreadable — spawn decides
    };
    use std::os::unix::fs::FileTypeExt;
    for e in entries.flatten() {
        // `symlink_metadata`-equivalent: DirEntry::metadata does NOT
        // follow symlinks — a symlinked socket is left alone.
        let Ok(meta) = e.metadata() else { continue };
        if meta.file_type().is_socket() {
            let _ = std::fs::remove_file(e.path());
        }
    }
}
