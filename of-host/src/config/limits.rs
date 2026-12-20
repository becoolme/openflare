//! `[limits]` validation and conversion, plus `[limits.rssBurst]`.

use super::{ConfigError, LimitsConfig};
use crate::memory_headroom::RssBurst;
use serde::Deserialize;

/// `[limits.rssBurst]` — lets a tenant exceed `maxRssBytes` while the
/// machine has memory to spare (see `crate::memory_headroom`).
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RssBurstConfig {
    /// Hard ceiling; must be above `maxRssBytes`.
    pub max_bytes: u64,
    /// Memory that must stay available. Default 512 MiB.
    #[serde(default = "default_reserve_bytes")]
    pub reserve_bytes: u64,
}

fn default_reserve_bytes() -> u64 {
    512 * 1024 * 1024
}

impl LimitsConfig {
    /// Fail closed on numeric bounds that cannot express a useful
    /// tenant cap. 0 is the documented explicit-inherit escape hatch;
    /// nonzero values must stay inside the kernel-useful range.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.rlimit_nofile != 0 && !(16..=1_048_576).contains(&self.rlimit_nofile) {
            return Err(ConfigError::Parse(
                "limits.rlimitNofile must be 0 or 16..1048576",
            ));
        }
        if self.rlimit_nproc != 0 && !(16..=65_536).contains(&self.rlimit_nproc) {
            return Err(ConfigError::Parse(
                "limits.rlimitNproc must be 0 or 16..65536",
            ));
        }
        if self.rlimit_fsize_bytes != 0 && !(1 << 20..=1 << 40).contains(&self.rlimit_fsize_bytes) {
            return Err(ConfigError::Parse(
                "limits.rlimitFsizeBytes must be 0 or 1MiB..1TiB",
            ));
        }
        self.cgroup.validate()?;
        self.validate_rss_burst()?;
        self.cpu_runaway.validate()
    }

    fn validate_rss_burst(&self) -> Result<(), ConfigError> {
        let Some(burst) = &self.rss_burst else {
            return Ok(());
        };
        let Some(soft) = self.max_rss_bytes else {
            return Err(ConfigError::Parse(
                "limits.rssBurst requires limits.maxRssBytes",
            ));
        };
        if burst.max_bytes <= soft {
            return Err(ConfigError::Parse(
                "limits.rssBurst.maxBytes must be above limits.maxRssBytes",
            ));
        }
        if burst.reserve_bytes == 0 {
            return Err(ConfigError::Parse(
                "limits.rssBurst.reserveBytes must be > 0",
            ));
        }
        // The tenant's own cgroup counts as memory room: with less than the
        // reserve left below the cap it would restart short of the ceiling.
        let cap = self.cgroup.memory_max_bytes;
        if self.cgroup.enabled
            && cap != 0
            && burst.max_bytes.saturating_add(burst.reserve_bytes) > cap
        {
            return Err(ConfigError::Parse(
                "limits.cgroup.memoryMaxBytes must cover limits.rssBurst maxBytes + reserveBytes",
            ));
        }
        Ok(())
    }

    /// Into spec limits.
    pub fn resource_limits(&self) -> crate::spec::ResourceLimits {
        crate::spec::ResourceLimits {
            max_rss_bytes: self.max_rss_bytes,
            rss_burst: self.rss_burst.as_ref().map(|b| RssBurst {
                max_bytes: b.max_bytes,
                reserve_bytes: b.reserve_bytes,
            }),
            max_fds: self.max_fds,
            rlimits: of_config::isolation::ProcessRlimits {
                max_open_files: (self.rlimit_nofile != 0).then_some(self.rlimit_nofile),
                max_processes: (self.rlimit_nproc != 0).then_some(self.rlimit_nproc),
                max_file_size_bytes: (self.rlimit_fsize_bytes != 0)
                    .then_some(self.rlimit_fsize_bytes),
            },
            runaway: self.cpu_runaway.spec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(text: &str) -> LimitsConfig {
        toml::from_str(text).unwrap()
    }

    #[test]
    fn rss_burst_is_optional_and_maps_to_the_spec() {
        assert_eq!(
            limits("maxRssBytes = 100").resource_limits().rss_burst,
            None
        );
        let l = limits("maxRssBytes = 100\n[rssBurst]\nmaxBytes = 400\n");
        l.validate().unwrap();
        assert_eq!(
            l.resource_limits().rss_burst,
            Some(RssBurst {
                max_bytes: 400,
                reserve_bytes: 512 * 1024 * 1024,
            })
        );
        assert!(toml::from_str::<LimitsConfig>("[rssBurst]\nmaxByte = 1").is_err());
    }

    #[test]
    fn rss_burst_bounds_are_enforced() {
        for (text, needle) in [
            ("[rssBurst]\nmaxBytes = 400", "requires"),
            ("maxRssBytes = 400\n[rssBurst]\nmaxBytes = 400", "above"),
            (
                "maxRssBytes = 100\n[rssBurst]\nmaxBytes = 400\nreserveBytes = 0",
                "reserveBytes",
            ),
            (
                "maxRssBytes = 100\n[rssBurst]\nmaxBytes = 400\nreserveBytes = 50\n[cgroup]\nenabled = true\nroot = \"/sys/fs/cgroup/x\"\nmemoryMaxBytes = 449",
                "memoryMaxBytes",
            ),
        ] {
            let e = limits(text).validate().unwrap_err().to_string();
            assert!(e.contains(needle), "{text}: {e}");
        }
    }
}
