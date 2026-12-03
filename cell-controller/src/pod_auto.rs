//! Opt-in automatic in-cell Pod failover (DO failover stage 3).
//!
//! Mirrors `[d1sql].auto_failover` (see `d1_auto.rs`): off unless the
//! `[pod_auto_failover]` section sets `enabled = true`. The loop probes
//! every configured Pod through the RAW channel (so excluded Pods can
//! be judged for recovery) and drives the stage 2 exclusion set:
//!
//! - a live Pod whose `PodChannel::probe` fails `failure_threshold`
//!   times in a row is excluded;
//! - after any automatic action (exclude or readmit) no further action
//!   runs for `cooldown_secs` (bounds churn from a flapping Pod);
//! - an automatically excluded Pod is readmitted only after
//!   `recovery_threshold` consecutive passing probes (and the cooldown);
//! - at most `max_excluded` Pods (counting operator exclusions) may be
//!   excluded at once. Losing most of a cell is more likely a
//!   controller-side partition than mass Pod death, so the cap fails
//!   closed (the default is 1).
//!
//! A probe FAILURE is `Err` from `probe` (unreachable / timeout). A Pod
//! that answers `ready = false` is alive (restoring) and counts as a
//! pass. Each exclusion records its source (operator or auto) in the
//! exclusion file; the loop readmits only pods recorded as auto, checked
//! under the file lock at readmit time. An operator exclusion (including
//! an operator readmit followed by a re-exclude, or an operator exclude
//! of an auto-excluded pod) therefore is never auto-readmitted, and the
//! ownership survives a controller restart. Files written before the
//! source existed read as operator exclusions.
//!
//! Replicas sharing the state dir on one host serialize exclusion-file
//! updates with an flock'd sidecar lock, but each runs its own loop: two
//! racing decisions can briefly exceed `max_excluded` by one per extra
//! replica (a wrong exclusion only causes unnecessary moves, never split
//! brain), so run auto failover on one active controller. Replicas on
//! different hosts do not share the file and are not coordinated.

use crate::pod::PodChannel;
use crate::pod_exclusion::{ExclusionSource, PodExclusions};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PodAutoFailoverConfig {
    /// Master switch. Default OFF.
    #[serde(default)]
    pub enabled: bool,
    /// Consecutive failed probes before a live Pod is excluded (default 3).
    #[serde(default = "default_failure_threshold")]
    pub failure_threshold: u32,
    /// Consecutive passing probes before an auto-excluded Pod re-enters
    /// (default 5).
    #[serde(default = "default_recovery_threshold")]
    pub recovery_threshold: u32,
    /// Minimum time between automatic actions (default 300s).
    #[serde(default = "default_cooldown_secs")]
    pub cooldown_secs: u64,
    /// Max Pods excluded at once, operator exclusions included (default 1).
    #[serde(default = "default_max_excluded")]
    pub max_excluded: u32,
    /// Probe cadence (default 10s).
    #[serde(default = "default_probe_interval_secs")]
    pub probe_interval_secs: u64,
}

fn default_failure_threshold() -> u32 {
    3
}
fn default_recovery_threshold() -> u32 {
    5
}
fn default_cooldown_secs() -> u64 {
    300
}
fn default_max_excluded() -> u32 {
    1
}
fn default_probe_interval_secs() -> u64 {
    10
}

impl Default for PodAutoFailoverConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            failure_threshold: default_failure_threshold(),
            recovery_threshold: default_recovery_threshold(),
            cooldown_secs: default_cooldown_secs(),
            max_excluded: default_max_excluded(),
            probe_interval_secs: default_probe_interval_secs(),
        }
    }
}

impl PodAutoFailoverConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=20).contains(&self.failure_threshold) {
            return Err("pod_auto_failover.failure_threshold out of range [1,20]".into());
        }
        if !(1..=100).contains(&self.recovery_threshold) {
            return Err("pod_auto_failover.recovery_threshold out of range [1,100]".into());
        }
        if !(30..=86_400).contains(&self.cooldown_secs) {
            return Err("pod_auto_failover.cooldown_secs out of range [30,86400]".into());
        }
        if !(1..=16).contains(&self.max_excluded) {
            return Err("pod_auto_failover.max_excluded out of range [1,16]".into());
        }
        if !(2..=300).contains(&self.probe_interval_secs) {
            return Err("pod_auto_failover.probe_interval_secs out of range [2,300]".into());
        }
        Ok(())
    }

    pub fn probe_interval(&self) -> Duration {
        Duration::from_secs(self.probe_interval_secs)
    }
}

/// What one tick decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PodAutoEvent {
    Excluded(String),
    Readmitted(String),
    /// Wanted to exclude but `max_excluded` is reached.
    SuppressedMaxExcluded(String),
    /// Wanted to act but the cooldown has not elapsed.
    SuppressedCooldown(String),
    /// The exclusion store refused or failed (e.g. last live pod).
    Refused(String, String),
}

#[derive(Default)]
struct PodState {
    consecutive_failures: u32,
    consecutive_passes: u32,
}

pub struct PodAutoFailover {
    cfg: PodAutoFailoverConfig,
    state: BTreeMap<String, PodState>,
    last_action: Option<Instant>,
}

impl PodAutoFailover {
    pub fn new(cfg: PodAutoFailoverConfig) -> Self {
        Self {
            cfg,
            state: BTreeMap::new(),
            last_action: None,
        }
    }

    pub fn config(&self) -> &PodAutoFailoverConfig {
        &self.cfg
    }

    fn cooling_down(&self, now: Instant) -> bool {
        self.last_action.is_some_and(|t| {
            now.saturating_duration_since(t) < Duration::from_secs(self.cfg.cooldown_secs)
        })
    }

    /// One probe-and-decide cycle. `raw` must be the channel BEFORE the
    /// exclusion filter (its `pods()` is the configured set).
    pub async fn tick(
        &mut self,
        raw: &dyn PodChannel,
        exclusions: &PodExclusions,
        now: Instant,
    ) -> Vec<PodAutoEvent> {
        let configured = raw.pods();
        // Fold this tick's probes into the streaks.
        for pod in &configured {
            let ok = raw.probe(pod).await.is_ok();
            let st = self.state.entry(pod.clone()).or_default();
            if ok {
                st.consecutive_passes = st.consecutive_passes.saturating_add(1);
                st.consecutive_failures = 0;
            } else {
                st.consecutive_failures = st.consecutive_failures.saturating_add(1);
                st.consecutive_passes = 0;
            }
        }
        self.state.retain(|p, _| configured.contains(p));

        let mut excluded = exclusions.excluded();
        // Stale ids (pods removed from config) are inert: they neither
        // serve nor count against `max_excluded`.
        let stale: Vec<String> = excluded
            .iter()
            .filter(|p| !configured.contains(*p))
            .cloned()
            .collect();
        // Ownership is the persisted source: operator readmit / re-exclude
        // clears it, and it survives a controller restart.
        let auto_excluded = exclusions.auto_excluded();

        let mut events = Vec::new();

        // Recovery first (frees capacity), then new exclusions. At most
        // one action per tick; the cooldown then spaces further ones.
        let recovered: Vec<String> = auto_excluded
            .iter()
            .filter(|p| {
                self.state
                    .get(*p)
                    .is_some_and(|s| s.consecutive_passes >= self.cfg.recovery_threshold)
            })
            .cloned()
            .collect();
        if let Some(pod) = recovered.into_iter().next() {
            if self.cooling_down(now) {
                events.push(PodAutoEvent::SuppressedCooldown(pod));
            } else {
                match exclusions.readmit_with(&pod, &configured, ExclusionSource::Auto) {
                    Ok(()) => {
                        self.last_action = Some(now);
                        events.push(PodAutoEvent::Readmitted(pod));
                    }
                    Err(e) => events.push(PodAutoEvent::Refused(pod, e.to_string())),
                }
                return events;
            }
        }

        let failing: Vec<String> = configured
            .iter()
            .filter(|p| !excluded.contains(*p))
            .filter(|p| {
                self.state
                    .get(*p)
                    .is_some_and(|s| s.consecutive_failures >= self.cfg.failure_threshold)
            })
            .cloned()
            .collect();
        for pod in failing {
            let live_excluded = excluded.len() - stale.len();
            if live_excluded as u32 >= self.cfg.max_excluded {
                events.push(PodAutoEvent::SuppressedMaxExcluded(pod));
                continue;
            }
            if self.cooling_down(now) {
                events.push(PodAutoEvent::SuppressedCooldown(pod));
                continue;
            }
            match exclusions.exclude_with(&pod, &configured, ExclusionSource::Auto) {
                Ok(()) => {
                    excluded.insert(pod.clone());
                    self.last_action = Some(now);
                    events.push(PodAutoEvent::Excluded(pod));
                }
                Err(e) => events.push(PodAutoEvent::Refused(pod, e.to_string())),
            }
        }
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pod::{MemoryPodChannel, PodError};
    use std::sync::Arc;

    fn cfg() -> PodAutoFailoverConfig {
        PodAutoFailoverConfig {
            enabled: true,
            failure_threshold: 3,
            recovery_threshold: 2,
            cooldown_secs: 60,
            max_excluded: 1,
            probe_interval_secs: 10,
        }
    }

    struct Rig {
        mem: Arc<MemoryPodChannel>,
        ex: Arc<PodExclusions>,
        auto: PodAutoFailover,
        t0: Instant,
    }

    fn rig(pods: &[&str], cfg: PodAutoFailoverConfig) -> Rig {
        Rig {
            mem: Arc::new(MemoryPodChannel::new(pods)),
            ex: Arc::new(PodExclusions::open(None).unwrap()),
            auto: PodAutoFailover::new(cfg),
            t0: Instant::now(),
        }
    }

    impl Rig {
        async fn tick(&mut self, secs: u64) -> Vec<PodAutoEvent> {
            let now = self.t0 + Duration::from_secs(secs);
            self.auto.tick(&*self.mem, &self.ex, now).await
        }
        fn down(&self, pod: &str) {
            self.mem.set_probe_error(pod, PodError::Unreachable);
        }
        fn up(&self, pod: &str) {
            self.mem.clear_probe_error(pod);
        }
        fn excluded(&self) -> Vec<String> {
            self.ex.excluded().into_iter().collect()
        }
    }

    #[test]
    fn config_defaults_off_and_validates() {
        let c: PodAutoFailoverConfig = toml::from_str("").unwrap();
        assert!(!c.enabled);
        assert_eq!((c.failure_threshold, c.max_excluded), (3, 1));
        c.validate().unwrap();
        assert!(toml::from_str::<PodAutoFailoverConfig>("bogus = 1").is_err());
        let mut bad = cfg();
        bad.cooldown_secs = 1;
        assert!(bad.validate().is_err());
        bad = cfg();
        bad.max_excluded = 0;
        assert!(bad.validate().is_err());
    }

    #[tokio::test]
    async fn excludes_only_after_failure_threshold() {
        let mut r = rig(&["p0", "p1", "p2"], cfg());
        r.down("p1");
        assert!(r.tick(0).await.is_empty());
        assert!(r.tick(10).await.is_empty());
        assert!(r.excluded().is_empty(), "2 < threshold 3");
        assert_eq!(r.tick(20).await, vec![PodAutoEvent::Excluded("p1".into())]);
        assert_eq!(r.excluded(), vec!["p1".to_string()]);
        // A not-ready-but-answering pod is alive: never excluded.
        r.mem.set_ready("p0", false);
        for i in 0..6 {
            r.tick(30 + i * 10).await;
        }
        assert_eq!(r.excluded(), vec!["p1".to_string()]);
    }

    #[tokio::test]
    async fn a_passing_probe_resets_the_failure_streak() {
        let mut r = rig(&["p0", "p1"], cfg());
        r.down("p1");
        r.tick(0).await;
        r.tick(10).await;
        r.up("p1");
        r.tick(20).await;
        r.down("p1");
        r.tick(30).await;
        r.tick(40).await;
        assert!(r.excluded().is_empty(), "streak restarted after the pass");
    }

    #[tokio::test]
    async fn flapping_is_bounded_by_cooldown() {
        let mut r = rig(&["p0", "p1", "p2"], cfg());
        r.down("p1");
        for t in [0, 10, 20] {
            r.tick(t).await;
        }
        assert_eq!(r.excluded(), vec!["p1".to_string()]); // action at t=20
                                                          // p1 recovers; two passes meet recovery_threshold at t=40, but
                                                          // the cooldown (60s from t=20) holds the readmit.
        r.up("p1");
        r.tick(30).await;
        assert_eq!(
            r.tick(40).await,
            vec![PodAutoEvent::SuppressedCooldown("p1".into())]
        );
        assert_eq!(r.excluded(), vec!["p1".to_string()]);
        // Cooldown elapsed: readmitted.
        assert_eq!(
            r.tick(80).await,
            vec![PodAutoEvent::Readmitted("p1".into())]
        );
        assert!(r.excluded().is_empty());
        // p1 flaps down again right away: exclusion is held by the
        // cooldown started by the readmit (t=80), not applied at once.
        r.down("p1");
        r.tick(90).await;
        r.tick(100).await;
        assert_eq!(
            r.tick(110).await,
            vec![PodAutoEvent::SuppressedCooldown("p1".into())]
        );
        assert!(r.excluded().is_empty());
        assert_eq!(r.tick(140).await, vec![PodAutoEvent::Excluded("p1".into())]);
    }

    #[tokio::test]
    async fn max_excluded_caps_exclusions_including_operator_ones() {
        let mut r = rig(&["p0", "p1", "p2"], cfg());
        r.down("p0");
        r.down("p1");
        for t in [0, 10] {
            r.tick(t).await;
        }
        let ev = r.tick(20).await;
        assert_eq!(
            ev,
            vec![
                PodAutoEvent::Excluded("p0".into()),
                PodAutoEvent::SuppressedMaxExcluded("p1".into())
            ]
        );
        assert_eq!(r.excluded(), vec!["p0".to_string()]);
        // Still suppressed later: a mass failure never empties the cell.
        assert_eq!(
            r.tick(500).await,
            vec![PodAutoEvent::SuppressedMaxExcluded("p1".into())]
        );
        assert_eq!(r.excluded(), vec!["p0".to_string()]);

        // An operator exclusion consumes the same budget.
        let mut r2 = rig(&["p0", "p1", "p2"], cfg());
        let configured: Vec<String> = vec!["p0".into(), "p1".into(), "p2".into()];
        r2.ex.exclude("p2", &configured).unwrap();
        r2.down("p0");
        r2.tick(0).await;
        r2.tick(10).await;
        assert_eq!(
            r2.tick(20).await,
            vec![PodAutoEvent::SuppressedMaxExcluded("p0".into())]
        );
        assert_eq!(r2.excluded(), vec!["p2".to_string()]);
    }

    #[tokio::test]
    async fn readmits_only_after_recovery_threshold_and_never_operator_exclusions() {
        let mut r = rig(&["p0", "p1", "p2"], cfg());
        let configured: Vec<String> = vec!["p0".into(), "p1".into(), "p2".into()];
        r.down("p1");
        for t in [0, 10, 20] {
            r.tick(t).await;
        }
        assert_eq!(r.excluded(), vec!["p1".to_string()]);
        r.up("p1");
        // One pass is not enough; a failure in between resets it.
        r.tick(100).await;
        r.down("p1");
        r.tick(110).await;
        r.up("p1");
        r.tick(120).await;
        assert_eq!(r.excluded(), vec!["p1".to_string()], "1 consecutive pass");
        assert_eq!(
            r.tick(130).await,
            vec![PodAutoEvent::Readmitted("p1".into())]
        );
        assert!(r.excluded().is_empty());

        // An operator-excluded pod that probes healthy is left alone.
        r.ex.exclude("p0", &configured).unwrap();
        for i in 0..10 {
            assert!(r.tick(300 + i * 10).await.is_empty());
        }
        assert_eq!(r.excluded(), vec!["p0".to_string()]);
    }

    #[tokio::test]
    async fn never_excludes_the_last_live_pod() {
        let mut c = cfg();
        c.max_excluded = 4;
        let mut r = rig(&["p0", "p1"], c);
        r.down("p0");
        r.down("p1");
        r.tick(0).await;
        r.tick(10).await;
        let ev = r.tick(20).await;
        assert_eq!(ev.len(), 2);
        assert!(matches!(ev[0], PodAutoEvent::Excluded(_)));
        // The second is held by the cooldown first; after it, the store
        // refuses the last live pod.
        assert!(matches!(ev[1], PodAutoEvent::SuppressedCooldown(_)));
        let ev = r.tick(200).await;
        assert!(matches!(&ev[..], [PodAutoEvent::Refused(_, m)] if m.contains("last live")));
        assert_eq!(r.excluded().len(), 1);
    }

    #[tokio::test]
    async fn stale_excluded_ids_do_not_consume_max_excluded() {
        let dir = std::env::temp_dir().join(format!("pod-auto-stale-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ex.json");
        std::fs::write(&path, br#"{"v":1,"excluded":["gone"]}"#).unwrap();
        let mut r = rig(&["p0", "p1", "p2"], cfg());
        r.ex = Arc::new(PodExclusions::open(Some(path)).unwrap());
        r.down("p0");
        r.tick(0).await;
        r.tick(10).await;
        assert_eq!(r.tick(20).await, vec![PodAutoEvent::Excluded("p0".into())]);
    }
}
