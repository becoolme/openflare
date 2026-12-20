//! Burst above the soft RSS limit while the machine has memory to spare.
//!
//! `[limits] maxRssBytes` alone is a fixed line: crossing it restarts the
//! tenant even on an idle machine. `[limits.rssBurst]` turns it into a soft
//! limit. Between the soft limit and `maxBytes` the tenant keeps running as
//! long as `reserveBytes` stay available; above `maxBytes` it always
//! restarts.
//!
//! "Available" is the smaller of the host's `MemAvailable` and the room left
//! in every cgroup v2 level that contains the process, so a container limit
//! counts. When that cannot be established (cgroup v1, another OS, an
//! unreadable file) the answer is `None` and the soft limit is enforced.

use crate::monitor::{over_limit, ResourceUsage};
use crate::spec::ResourceLimits;
use std::path::{Component, Path};
use std::time::{Duration, Instant};

/// Minimum spacing between restarts caused by low machine memory. One
/// restart may free enough for every other tenant, so they go one by one.
pub const PRESSURE_RESTART_INTERVAL: Duration = Duration::from_secs(15);

/// Room above `max_rss_bytes` (`[limits.rssBurst]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RssBurst {
    /// Hard ceiling: above it the tenant always restarts.
    pub max_bytes: u64,
    /// Memory that must stay available for the tenant to keep bursting.
    pub reserve_bytes: u64,
}

/// Outcome of one limit check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitVerdict {
    /// Inside every limit.
    Within,
    /// Above the soft RSS limit, allowed while memory is free.
    Burst {
        /// Available bytes the decision was based on.
        available: u64,
    },
    /// Restart now; the string is the metric/log reason.
    Restart(&'static str),
    /// Machine memory is short: restart, but paced across tenants.
    Pressure {
        /// Available bytes the decision was based on.
        available: u64,
    },
}

/// Judge one sample. `available` is only called inside the burst range.
pub fn judge(
    usage: &ResourceUsage,
    limits: &ResourceLimits,
    available: impl FnOnce() -> Option<u64>,
) -> LimitVerdict {
    if !over_limit(usage, limits) {
        return LimitVerdict::Within;
    }
    if matches!((usage.fds, limits.max_fds), (Some(n), Some(max)) if n > max) {
        return LimitVerdict::Restart("fds");
    }
    let Some(burst) = limits.rss_burst else {
        return LimitVerdict::Restart("rss");
    };
    if usage.rss_bytes.is_some_and(|rss| rss > burst.max_bytes) {
        return LimitVerdict::Restart("rss_ceiling");
    }
    match available() {
        None => LimitVerdict::Restart("memory_unknown"),
        Some(available) if available < burst.reserve_bytes => LimitVerdict::Pressure { available },
        Some(available) => LimitVerdict::Burst { available },
    }
}

/// Whether a second process may be prewarmed next to the serving one: the
/// configured reserve must be free. Without `rssBurst`, or with an unknown
/// reading, prewarm is never refused.
pub fn admits_prewarm(limits: &ResourceLimits, available: Option<u64>) -> bool {
    match (limits.rss_burst, available) {
        (Some(burst), Some(available)) => available >= burst.reserve_bytes,
        _ => true,
    }
}

/// Take the pressure-restart turn when the previous one is old enough.
pub fn claim_turn(last: &mut Option<Instant>, now: Instant) -> bool {
    if last.is_some_and(|t| now.saturating_duration_since(t) < PRESSURE_RESTART_INTERVAL) {
        return false;
    }
    *last = Some(now);
    true
}

/// Bytes `pid` can still take before the host or one of its cgroups runs
/// short. `None` = not established.
pub fn available_memory(proc_root: &Path, cgroup_root: &Path, pid: u32) -> Option<u64> {
    let mut available = field(
        &std::fs::read_to_string(proc_root.join("meminfo")).ok()?,
        "MemAvailable:",
    )?
    .checked_mul(1024)?;
    // Only the unified hierarchy has this file; with v1 (or hybrid) the
    // memory limits live elsewhere and cannot be judged from here.
    if !cgroup_root.join("cgroup.controllers").is_file() {
        return None;
    }
    let membership =
        std::fs::read_to_string(proc_root.join(pid.to_string()).join("cgroup")).ok()?;
    let rel = membership.lines().find_map(|l| l.strip_prefix("0::/"))?;
    // `..` = the process sits outside this cgroup namespace.
    if !Path::new(rel)
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
    {
        return None;
    }
    let leaf = cgroup_root.join(rel);
    for dir in leaf.ancestors().take_while(|d| d.starts_with(cgroup_root)) {
        if let Some(room) = cgroup_room(dir)? {
            available = available.min(room);
        }
    }
    Some(available)
}

/// Room left in one cgroup. `Some(None)` = this level sets no limit.
fn cgroup_room(dir: &Path) -> Option<Option<u64>> {
    if !dir.is_dir() {
        return None;
    }
    let max = match std::fs::read_to_string(dir.join("memory.max")) {
        Ok(text) => text,
        // The real root and levels without the memory controller.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(None),
        Err(_) => return None,
    };
    if max.trim() == "max" {
        return Some(None);
    }
    let max: u64 = max.trim().parse().ok()?;
    let current: u64 = std::fs::read_to_string(dir.join("memory.current"))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    // Page cache is reclaimed before the limit bites; `MemAvailable`
    // counts it as available too.
    let stat = std::fs::read_to_string(dir.join("memory.stat")).ok()?;
    let cache = field(&stat, "inactive_file")?.saturating_add(field(&stat, "active_file")?);
    Some(Some(max.saturating_sub(current.saturating_sub(cache))))
}

/// Number following `key` in a `key value` line file.
fn field(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .map(str::split_whitespace)
        .find_map(|mut words| (words.next() == Some(key)).then(|| words.next()?.parse().ok())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    fn limits(burst: bool) -> ResourceLimits {
        ResourceLimits {
            max_rss_bytes: Some(512 * MIB),
            max_fds: Some(100),
            rss_burst: burst.then_some(RssBurst {
                max_bytes: 2048 * MIB,
                reserve_bytes: 512 * MIB,
            }),
            ..Default::default()
        }
    }

    fn rss(mib: u64) -> ResourceUsage {
        ResourceUsage {
            rss_bytes: Some(mib * MIB),
            fds: Some(10),
            cpu_seconds: None,
        }
    }

    #[test]
    fn judge_covers_every_zone() {
        let l = limits(true);
        let avail = |mib: u64| move || Some(mib * MIB);
        assert_eq!(judge(&rss(512), &l, avail(0)), LimitVerdict::Within);
        assert_eq!(
            judge(&rss(513), &l, avail(512)),
            LimitVerdict::Burst {
                available: 512 * MIB
            }
        );
        assert_eq!(
            judge(&rss(2048), &l, avail(511)),
            LimitVerdict::Pressure {
                available: 511 * MIB
            }
        );
        assert_eq!(
            judge(&rss(2049), &l, avail(9000)),
            LimitVerdict::Restart("rss_ceiling")
        );
        assert_eq!(
            judge(&rss(600), &l, || None),
            LimitVerdict::Restart("memory_unknown")
        );
        let mut fds = rss(600);
        fds.fds = Some(101);
        assert_eq!(judge(&fds, &l, avail(9000)), LimitVerdict::Restart("fds"));
        assert_eq!(
            judge(&ResourceUsage::default(), &l, || None),
            LimitVerdict::Within
        );
    }

    #[test]
    fn without_burst_the_soft_limit_is_the_only_limit() {
        assert_eq!(
            judge(&rss(513), &limits(false), || panic!("not consulted")),
            LimitVerdict::Restart("rss")
        );
    }

    #[test]
    fn prewarm_needs_room_for_a_second_process() {
        assert!(admits_prewarm(&limits(true), Some(512 * MIB)));
        assert!(!admits_prewarm(&limits(true), Some(511 * MIB)));
        assert!(admits_prewarm(&limits(true), None));
        assert!(admits_prewarm(&limits(false), Some(0)), "not opted in");
    }

    #[test]
    fn pressure_turns_are_spaced() {
        let t0 = Instant::now();
        let mut last = None;
        assert!(claim_turn(&mut last, t0));
        assert!(!claim_turn(&mut last, t0 + Duration::from_secs(14)));
        assert!(claim_turn(&mut last, t0 + Duration::from_secs(15)));
    }

    struct Fixture(tempfile::TempDir);

    impl Fixture {
        fn new(cgroup: &str) -> Self {
            let f = Self(tempfile::tempdir().unwrap());
            f.write("proc/meminfo", "MemTotal: 8000 kB\nMemAvailable: 4000 kB\n");
            f.write("proc/7/cgroup", cgroup);
            f.write("cg/cgroup.controllers", "memory\n");
            f
        }
        fn write(&self, rel: &str, text: &str) {
            let p = self.0.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
        fn group(&self, rel: &str, max: &str, current: u64, cache: u64) {
            self.write(&format!("cg/{rel}memory.max"), max);
            self.write(&format!("cg/{rel}memory.current"), &format!("{current}\n"));
            self.write(
                &format!("cg/{rel}memory.stat"),
                &format!(
                    "anon 1\ninactive_file {}\nactive_file {}\n",
                    cache / 2,
                    cache - cache / 2
                ),
            );
        }
        fn read(&self) -> Option<u64> {
            available_memory(&self.0.path().join("proc"), &self.0.path().join("cg"), 7)
        }
    }

    #[test]
    fn host_memory_applies_without_a_cgroup_limit() {
        let f = Fixture::new("0::/\n");
        assert_eq!(f.read(), Some(4000 * 1024));
        f.group("", "max\n", 1, 0);
        assert_eq!(f.read(), Some(4000 * 1024));
    }

    #[test]
    fn tightest_cgroup_level_wins() {
        let f = Fixture::new("0::/pod/leaf\n");
        f.group("", "900000\n", 100_000, 0);
        f.group("pod/", "600000\n", 500_000, 50_000);
        f.group("pod/leaf/", "max\n", 400_000, 0);
        assert_eq!(f.read(), Some(150_000));
        f.group("pod/leaf/", "400000\n", 500_000, 0);
        assert_eq!(f.read(), Some(0), "usage above the limit is no room");
    }

    #[test]
    fn anything_unclear_is_unknown() {
        assert_eq!(Fixture::new("5:memory:/x\n").read(), None, "v1 only");
        assert_eq!(Fixture::new("0::/../other\n").read(), None, "outside");
        assert_eq!(Fixture::new("0::/gone\n").read(), None, "not mounted");
        let f = Fixture::new("0::/\n");
        f.write("cg/memory.max", "1000\n");
        assert_eq!(f.read(), None, "limit without usage");
        let f = Fixture::new("0::/\n");
        std::fs::remove_file(f.0.path().join("cg/cgroup.controllers")).unwrap();
        assert_eq!(f.read(), None, "no unified hierarchy");
    }
}
