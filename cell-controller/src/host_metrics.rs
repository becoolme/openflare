//! Whole-host sampling (CPU / memory / load / disks) for the cell report.
//!
//! Reads `/proc` and `statvfs` through [`ProcSource`] so parsing is testable
//! on any OS. On non-Linux, [`LinuxProc`] yields `None` everywhere and the
//! sampler reports nothing (never zeros).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const MAX_DISKS: usize = 8;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct HostReport {
    pub node: String,
    pub sampled_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_usage_ratio: Option<f64>,
    /// Online logical CPUs of the machine, never a container CPU limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_available_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load1: Option<f64>,
    #[serde(default)]
    pub disks: Vec<DiskReport>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DiskReport {
    pub mount: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
}

pub trait ProcSource: Send + Sync {
    fn read(&self, path: &str) -> Option<String>;
    /// `(total_bytes, free_bytes)` of the filesystem at `path`.
    fn statvfs(&self, path: &Path) -> Option<(u64, u64)>;
}

/// Real `/proc` + `statvfs`; always `None` outside Linux.
pub struct LinuxProc;

impl ProcSource for LinuxProc {
    #[cfg(target_os = "linux")]
    fn read(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }
    #[cfg(not(target_os = "linux"))]
    fn read(&self, _path: &str) -> Option<String> {
        None
    }

    #[cfg(target_os = "linux")]
    fn statvfs(&self, path: &Path) -> Option<(u64, u64)> {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        // SAFETY: `statvfs` is a plain C struct with no invalid bit patterns;
        // zero-initializing it before the libc call is valid.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c` is a valid NUL-terminated path and `st` a valid out-pointer.
        if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
            return None;
        }
        let frsize = st.f_frsize as u64;
        Some((st.f_blocks as u64 * frsize, st.f_bavail as u64 * frsize))
    }
    #[cfg(not(target_os = "linux"))]
    fn statvfs(&self, _path: &Path) -> Option<(u64, u64)> {
        None
    }
}

pub struct HostSampler<P: ProcSource> {
    proc: P,
    node: String,
    mounts: Vec<PathBuf>,
    prev_cpu: Option<(u64, u64)>,
}

/// Control-plane limit on a disk `mount` string.
const MAX_MOUNT_LEN: usize = 255;

/// `Some(reason)` when the control plane would reject this mount.
fn mount_problem(m: &Path) -> Option<&'static str> {
    let len = m.to_string_lossy().len();
    if len == 0 {
        Some("empty")
    } else if len > MAX_MOUNT_LEN {
        Some("longer than 255 chars")
    } else if !m.is_absolute() {
        Some("not an absolute path")
    } else {
        None
    }
}

/// `["/"]` plus the valid extras, de-duplicated, capped at [`MAX_DISKS`].
/// Invalid extras are dropped with a warning (called once at startup).
fn effective_mounts(extra: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = vec![PathBuf::from("/")];
    for m in extra {
        if let Some(reason) = mount_problem(&m) {
            tracing::warn!(
                len = m.as_os_str().len(),
                reason,
                "host_metrics_mounts: dropping mount"
            );
            continue;
        }
        if out.len() >= MAX_DISKS {
            break;
        }
        if !out.contains(&m) {
            out.push(m);
        }
    }
    out
}

/// `(idle, total)` from the aggregate `cpu` line of `/proc/stat`.
fn parse_cpu(stat: &str) -> Option<(u64, u64)> {
    let line = stat.lines().next()?;
    let mut it = line.split_whitespace();
    if it.next()? != "cpu" {
        return None;
    }
    let cols: Vec<u64> = it.take(8).map(|v| v.parse().ok()).collect::<Option<_>>()?;
    if cols.len() < 8 {
        return None;
    }
    Some((cols[3] + cols[4], cols.iter().sum()))
}

/// Online logical CPUs: the `cpuN` lines of `/proc/stat`. That file is
/// host-wide inside a container too, unlike the affinity- and quota-aware
/// `std::thread::available_parallelism`.
fn parse_cpu_count(stat: &str) -> Option<u32> {
    let count = stat
        .lines()
        .filter_map(|l| l.split_whitespace().next()?.strip_prefix("cpu"))
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .count();
    u32::try_from(count).ok().filter(|n| *n > 0)
}

fn meminfo_kb(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        let rest = l.strip_prefix(key)?.strip_prefix(':')?;
        rest.split_whitespace().next()?.parse::<u64>().ok()
    })
}

impl<P: ProcSource> HostSampler<P> {
    pub fn new(proc: P, node: String, mounts: Vec<PathBuf>) -> Self {
        Self {
            proc,
            node,
            mounts: effective_mounts(mounts),
            prev_cpu: None,
        }
    }

    /// `None` when nothing at all could be read (e.g. non-Linux).
    pub fn sample(&mut self, now_ms: i64) -> Option<HostReport> {
        let stat = self.proc.read("/proc/stat");
        let cpu_usage_ratio = stat.as_deref().and_then(|t| self.sample_cpu(t));
        let cpu_count = stat.as_deref().and_then(parse_cpu_count);
        let meminfo = self.proc.read("/proc/meminfo");
        let mem_total_bytes = meminfo
            .as_deref()
            .and_then(|t| meminfo_kb(t, "MemTotal"))
            .map(|kb| kb * 1024);
        let mem_available_bytes = meminfo
            .as_deref()
            .and_then(|t| meminfo_kb(t, "MemAvailable"))
            .map(|kb| kb * 1024);
        let load1 = self
            .proc
            .read("/proc/loadavg")
            .and_then(|t| t.split_whitespace().next()?.parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0);
        let disks: Vec<DiskReport> = self
            .mounts
            .iter()
            .filter_map(|m| {
                let (total, free) = self.proc.statvfs(m)?;
                Some(DiskReport {
                    mount: m.to_string_lossy().into_owned(),
                    total_bytes: total,
                    free_bytes: free.min(total),
                })
            })
            .collect();
        if cpu_usage_ratio.is_none()
            && cpu_count.is_none()
            && mem_total_bytes.is_none()
            && mem_available_bytes.is_none()
            && load1.is_none()
            && disks.is_empty()
        {
            return None;
        }
        Some(HostReport {
            node: self.node.clone(),
            sampled_at_ms: now_ms,
            cpu_usage_ratio,
            cpu_count,
            mem_total_bytes,
            mem_available_bytes,
            load1,
            disks,
        })
    }

    fn sample_cpu(&mut self, stat: &str) -> Option<f64> {
        let cur = parse_cpu(stat)?;
        let prev = self.prev_cpu.replace(cur)?;
        let d_total = cur.1.checked_sub(prev.1)?;
        let d_idle = cur.0.checked_sub(prev.0)?;
        if d_total == 0 {
            return None;
        }
        Some((1.0 - d_idle as f64 / d_total as f64).clamp(0.0, 1.0))
    }
}

/// Host sampling is on by default, except inside Kubernetes where it must be
/// requested explicitly (a pod's `/proc` is not the node).
pub fn host_metrics_enabled(cfg: Option<bool>, kubernetes_service_host: Option<&str>) -> bool {
    cfg.unwrap_or(kubernetes_service_host.is_none_or(|v| v.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeProc {
        files: Mutex<HashMap<String, String>>,
        disks: HashMap<PathBuf, (u64, u64)>,
    }
    impl FakeProc {
        fn set(&self, k: &str, v: &str) {
            self.files.lock().unwrap().insert(k.into(), v.into());
        }
    }
    impl ProcSource for std::sync::Arc<FakeProc> {
        fn read(&self, path: &str) -> Option<String> {
            self.files.lock().unwrap().get(path).cloned()
        }
        fn statvfs(&self, path: &Path) -> Option<(u64, u64)> {
            self.disks.get(path).copied()
        }
    }

    const STAT1: &str = "cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 1 2 3 4\n";
    // delta: idle(+iowait) 150, total 200 -> ratio 0.25
    const STAT2: &str = "cpu  125 0 125 800 150 0 0 0 0 0\n";

    fn sampler(fake: &std::sync::Arc<FakeProc>) -> HostSampler<std::sync::Arc<FakeProc>> {
        HostSampler::new(fake.clone(), "n1".into(), vec![])
    }

    #[test]
    fn cpu_ratio_from_two_samples() {
        let fake = std::sync::Arc::new(FakeProc::default());
        let mut s = sampler(&fake);
        fake.set("/proc/stat", STAT1);
        let _ = s.sample(1);
        fake.set("/proc/stat", STAT2);
        let r = s.sample(2).unwrap();
        assert!((r.cpu_usage_ratio.unwrap() - 0.25).abs() < 1e-9);
    }

    #[test]
    fn first_sample_has_no_cpu() {
        let fake = std::sync::Arc::new(FakeProc::default());
        fake.set("/proc/stat", STAT1);
        fake.set("/proc/loadavg", "0.50 0.4 0.3 1/100 42\n");
        let r = sampler(&fake).sample(1).unwrap();
        assert_eq!(r.cpu_usage_ratio, None);
        assert_eq!(r.load1, Some(0.5));
    }

    #[test]
    fn cpu_count_counts_per_cpu_lines_only() {
        let stat = "cpu  4 0 4 4 0 0 0 0\ncpu0 1 0 1 1\ncpu1 1 0 1 1\ncpu10 1 0 1 1\n\
                    cpufreq 9\nintr 5\nctxt 7\n";
        assert_eq!(parse_cpu_count(stat), Some(3));
        assert_eq!(parse_cpu_count("cpu  4 0 4 4 0 0 0 0\n"), None);
        assert_eq!(parse_cpu_count(""), None);

        // Known from the first sample on, before any usage ratio exists.
        let fake = std::sync::Arc::new(FakeProc::default());
        fake.set("/proc/stat", STAT1);
        let r = sampler(&fake).sample(1).unwrap();
        assert_eq!((r.cpu_usage_ratio, r.cpu_count), (None, Some(1)));
    }

    #[test]
    fn meminfo_missing_available_omits_mem() {
        let fake = std::sync::Arc::new(FakeProc::default());
        fake.set("/proc/meminfo", "MemTotal:  2048 kB\nMemFree: 10 kB\n");
        let r = sampler(&fake).sample(1).unwrap();
        assert_eq!(r.mem_total_bytes, Some(2048 * 1024));
        assert_eq!(r.mem_available_bytes, None);
        fake.set(
            "/proc/meminfo",
            "MemTotal: 2048 kB\nMemAvailable: 1024 kB\n",
        );
        let r = sampler(&fake).sample(2).unwrap();
        assert_eq!(r.mem_available_bytes, Some(1024 * 1024));
    }

    #[test]
    fn non_linux_returns_none() {
        let fake = std::sync::Arc::new(FakeProc::default());
        assert!(sampler(&fake).sample(1).is_none());
    }

    #[test]
    fn disks_dedup_and_cap() {
        let extra: Vec<PathBuf> = std::iter::once("/")
            .chain(["/data", "/data"])
            .map(PathBuf::from)
            .chain((0..20).map(|i| PathBuf::from(format!("/m{i}"))))
            .collect();
        let m = effective_mounts(extra);
        assert_eq!(m.len(), 8);
        assert_eq!(m[0], PathBuf::from("/"));
        assert_eq!(m[1], PathBuf::from("/data"));

        let mut fake = FakeProc::default();
        fake.disks.insert(PathBuf::from("/"), (100, 40));
        let fake = std::sync::Arc::new(fake);
        let r = sampler(&fake).sample(1).unwrap();
        assert_eq!(
            r.disks,
            vec![DiskReport {
                mount: "/".into(),
                total_bytes: 100,
                free_bytes: 40
            }]
        );
    }

    #[test]
    fn invalid_mounts_are_dropped_before_cap() {
        let long = format!("/{}", "a".repeat(299));
        assert_eq!(long.len(), 300);
        let mut extra = vec![
            PathBuf::from(&long),
            PathBuf::from(""),
            PathBuf::from("relative/dir"),
            PathBuf::from("/data"),
        ];
        extra.extend((0..20).map(|i| PathBuf::from(format!("/m{i}"))));
        let m = effective_mounts(extra);
        assert_eq!(m.len(), 8);
        assert_eq!(m[0], PathBuf::from("/"));
        assert_eq!(m[1], PathBuf::from("/data"));
        assert_eq!(m[2], PathBuf::from("/m0"));
        assert!(m
            .iter()
            .all(|p| p.is_absolute() && p.as_os_str().len() <= 255));
    }

    #[test]
    fn node_is_reported_verbatim() {
        let fake = std::sync::Arc::new(FakeProc::default());
        fake.set("/proc/loadavg", "0.1 0 0 1/1 1\n");
        let r = HostSampler::new(fake.clone(), "cell-7".into(), vec![])
            .sample(1)
            .unwrap();
        assert_eq!(r.node, "cell-7");
    }

    #[test]
    fn defaults_off_under_kubernetes() {
        assert!(!host_metrics_enabled(None, Some("10.0.0.1")));
        assert!(host_metrics_enabled(None, None));
        assert!(host_metrics_enabled(Some(true), Some("10.0.0.1")));
        assert!(!host_metrics_enabled(Some(false), None));
    }

    #[test]
    fn host_serializes_camel_case() {
        let full = HostReport {
            node: "n".into(),
            sampled_at_ms: 5,
            cpu_usage_ratio: Some(0.5),
            cpu_count: Some(4),
            mem_total_bytes: Some(10),
            mem_available_bytes: Some(4),
            load1: Some(1.5),
            disks: vec![DiskReport {
                mount: "/".into(),
                total_bytes: 9,
                free_bytes: 3,
            }],
        };
        let v = serde_json::to_value(&full).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "node": "n", "sampledAtMs": 5, "cpuUsageRatio": 0.5, "cpuCount": 4,
                "memTotalBytes": 10, "memAvailableBytes": 4, "load1": 1.5,
                "disks": [{"mount": "/", "totalBytes": 9, "freeBytes": 3}]
            })
        );
        let sparse = HostReport {
            node: "n".into(),
            sampled_at_ms: 5,
            cpu_usage_ratio: None,
            cpu_count: None,
            mem_total_bytes: None,
            mem_available_bytes: None,
            load1: None,
            disks: vec![],
        };
        assert_eq!(
            serde_json::to_value(&sparse).unwrap(),
            serde_json::json!({"node": "n", "sampledAtMs": 5, "disks": []})
        );
    }

    #[test]
    fn prod_config_accepts_absent_keys() {
        let base = "cell_id = \"c1\"\ncontrol_plane_url = \"https://cp\"\ntoken_file = \"/t\"\ntrusted_keys = []\n";
        let cfg: crate::prod::ProdConfig = toml::from_str(base).unwrap();
        assert_eq!(cfg.host_metrics, None);
        assert!(cfg.host_metrics_mounts.is_empty());
        let cfg: crate::prod::ProdConfig = toml::from_str(&format!(
            "{base}host_metrics = true\nhost_metrics_mounts = [\"/data\"]\n"
        ))
        .unwrap();
        assert_eq!(cfg.host_metrics, Some(true));
        assert_eq!(cfg.host_metrics_mounts, vec![PathBuf::from("/data")]);
    }
}
