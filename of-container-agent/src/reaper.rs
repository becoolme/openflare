//! Inactivity reaper state machine.
//!
//! Activity is deliberately **not** inferred from Docker API control traffic.
//! The of-host/container shim reports facade activity over the agent control
//! socket; Docker control-plane operations are too sparse and too easy to
//! confuse with actual container use. Docker is only the enforcement backend.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use crate::control_auth::ControlAuthConfig;
use crate::docker_control::{ContainerSummary, DockerControl};
use crate::lease::{now_unix_ms, LeaseSnapshot, LeaseWatchConfig, LeaseWatcher};

/// Upper bound on building one placement lease view. A store that is slow
/// enough to exceed it gives no usable view for this pass.
const LEASE_VIEW_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug)]
pub struct ReaperControlConfig {
    /// Unix socket used by a trusted control-plane reporter to submit signed
    /// activity claims. This is optional because CF inactivity semantics are
    /// owned by workerd; lease-only reclamation must not require a secret or
    /// expose an unused control plane.
    pub listen_path: PathBuf,
    pub inactivity_timeout: Duration,
    pub max_body_bytes: usize,
    /// Authenticated identity/channel configuration for activity claims.
    /// Mandatory whenever the control socket exists: filesystem reachability is
    /// never the authorization boundary.
    pub auth: ControlAuthConfig,
}

#[derive(Clone, Debug)]
pub struct ReaperConfig {
    /// Optional authenticated activity-control plane. Presence enables the
    /// inactivity-timeout backstop and startup quarantine; absence means the
    /// reaper only performs lease-linked/session resource hygiene and does not
    /// infer inactivity from missing reports.
    pub control: Option<ReaperControlConfig>,
    /// Exact workerd session label scope. The reaper never widens it.
    pub session_id: String,
    pub sweep_interval: Duration,
    /// Docker stop timeout (`?t=`). Docker sends SIGKILL after this grace.
    pub stop_grace_seconds: u64,
    /// Optional second reclamation path: stop groups whose DO placement lease
    /// is missing, expired, or held by another cell.
    pub lease_watch: Option<LeaseWatchConfig>,
}

impl ReaperConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_object_name(&self.session_id) {
            return Err("reaper session id contains forbidden characters".to_string());
        }
        if self.sweep_interval.is_zero() {
            return Err("reaper sweep interval must be greater than zero".to_string());
        }
        if self.stop_grace_seconds == 0 {
            return Err("reaper stop grace must be greater than zero".to_string());
        }
        if let Some(control) = &self.control {
            if !control.listen_path.is_absolute() {
                return Err("reaper control socket path must be absolute".to_string());
            }
            if control.inactivity_timeout.is_zero() {
                return Err("reaper inactivity timeout must be greater than zero".to_string());
            }
            if control.max_body_bytes == 0 {
                return Err("reaper control body limit must be greater than zero".to_string());
            }
            control.auth.validate()?;
        }
        if let Some(lease_watch) = &self.lease_watch {
            lease_watch.validate()?;
        }
        if self.control.is_none() && self.lease_watch.is_none() {
            return Err("reaper requires control or lease watching".to_string());
        }
        Ok(())
    }
}

pub trait DockerReaperControl {
    async fn list_session_containers(
        &mut self,
        session_id: &str,
    ) -> io::Result<Vec<ContainerSummary>>;

    async fn stop_container(&mut self, name: &str, grace_seconds: u64) -> io::Result<()>;
}

impl DockerReaperControl for DockerControl {
    async fn list_session_containers(
        &mut self,
        session_id: &str,
    ) -> io::Result<Vec<ContainerSummary>> {
        DockerControl::list_session_containers(self, session_id).await
    }

    async fn stop_container(&mut self, name: &str, grace_seconds: u64) -> io::Result<()> {
        DockerControl::stop_container(self, name, grace_seconds).await
    }
}

/// Tracks live workerd `/containers/<app>/wait` monitor connections. workerd
/// uses that RPC, the open connection is a truthful ownership signal: a
/// workerd ContainerClient is still managing the container. It is not Docker
/// control traffic inference and it is not a claim about tenant dataplane use.
/// Applications that never invoke monitor do not gain this protection.
#[derive(Clone, Default)]
pub struct OwnershipTracker {
    inner: Arc<Mutex<HashMap<String, usize>>>,
}

impl OwnershipTracker {
    pub fn acquire(&self, base_name: &str) -> OwnershipGuard {
        {
            let mut inner = self.inner.lock().expect("ownership tracker poisoned");
            *inner.entry(base_name.to_string()).or_insert(0) += 1;
        }
        OwnershipGuard {
            tracker: self.clone(),
            base_name: base_name.to_string(),
        }
    }

    pub fn is_owned(&self, base_name: &str) -> bool {
        self.inner
            .lock()
            .expect("ownership tracker poisoned")
            .get(base_name)
            .is_some_and(|count| *count > 0)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.inner.lock().expect("ownership tracker poisoned").len()
    }
}

pub struct OwnershipGuard {
    tracker: OwnershipTracker,
    base_name: String,
}

impl Drop for OwnershipGuard {
    fn drop(&mut self) {
        let mut inner = self
            .tracker
            .inner
            .lock()
            .expect("ownership tracker poisoned");
        if let Some(count) = inner.get_mut(&self.base_name) {
            *count -= 1;
            if *count == 0 {
                inner.remove(&self.base_name);
            }
        }
    }
}

#[derive(Clone, Default)]
pub struct ActivityTracker {
    inner: Arc<Mutex<HashMap<String, Instant>>>,
}

impl ActivityTracker {
    /// Record activity at receipt time. Client-supplied timestamps are never
    /// trusted: the control socket is only a signal channel, not a clock oracle.
    pub fn record(&self, base_name: &str) {
        self.inner
            .lock()
            .expect("activity tracker poisoned")
            .insert(base_name.to_string(), Instant::now());
    }

    fn drain(&self) -> HashMap<String, Instant> {
        std::mem::take(&mut *self.inner.lock().expect("activity tracker poisoned"))
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.inner.lock().expect("activity tracker poisoned").len()
    }
}

#[derive(Debug, Default, Eq, PartialEq)]
pub struct SweepReport {
    pub stopped: usize,
    pub expired_groups: usize,
    pub stop_errors: usize,
    /// The placement lease view could not be fully established, so the pass
    /// was skipped and nothing was stopped.
    pub skipped_incomplete_lease_view: bool,
}

pub struct Reaper<D> {
    docker: D,
    config: ReaperConfig,
    activity: ActivityTracker,
    ownership: OwnershipTracker,
    baselines: HashMap<String, Instant>,
    startup_quarantine: HashSet<String>,
    startup_swept: bool,
    lease_watcher: Option<Box<dyn LeaseWatcher>>,
    lease_view_timeout: Duration,
    /// Passes skipped because the lease view was incomplete, since start.
    /// Reported on every skip's log line as a running count.
    skipped_passes: u64,
}

impl<D: DockerReaperControl> Reaper<D> {
    pub fn new(docker: D, config: ReaperConfig, activity: ActivityTracker) -> Self {
        Self {
            docker,
            config,
            activity,
            ownership: OwnershipTracker::default(),
            baselines: HashMap::new(),
            startup_quarantine: HashSet::new(),
            startup_swept: false,
            lease_watcher: None,
            lease_view_timeout: LEASE_VIEW_TIMEOUT,
            skipped_passes: 0,
        }
    }

    /// Build the placement lease view for one pass: `Ok(None)` when lease
    /// watching is disabled, `Ok(Some(..))` only for a complete snapshot plus
    /// the local holder identity. Any listing/read error, truncation, invalid
    /// record, unreadable holder identity or timeout is an error.
    async fn lease_view(&mut self) -> io::Result<Option<(LeaseSnapshot, String)>> {
        let Some(watcher) = self.lease_watcher.as_mut() else {
            return Ok(None);
        };
        let snapshot = tokio::time::timeout(self.lease_view_timeout, watcher.snapshot())
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "placement lease snapshot timed out",
                )
            })??;
        let holder = self
            .config
            .lease_watch
            .as_ref()
            .ok_or_else(|| io::Error::other("lease watcher configured without lease config"))?
            .holder_identity()?;
        Ok(Some((snapshot, holder)))
    }

    pub fn with_lease_watcher(mut self, watcher: Box<dyn LeaseWatcher>) -> Self {
        self.lease_watcher = Some(watcher);
        self
    }

    pub fn with_ownership(mut self, ownership: OwnershipTracker) -> Self {
        self.ownership = ownership;
        self
    }

    /// The startup sweep is deliberately separate from normal expiry. Every
    /// running object that existed before this agent process is quarantined:
    /// stop it first, and only after it is observed not running can a later
    /// intentional start receive a fresh activity baseline.
    pub async fn initialize(&mut self) -> io::Result<()> {
        let containers = self
            .docker
            .list_session_containers(&self.config.session_id)
            .await?;
        self.startup_swept = true;
        if self.config.control.is_none() {
            // Lease-only mode must not kill a healthy generation merely because
            // the proxy restarted. Lease validation below is the truthful
            // reclamation signal; missing activity reports are not evidence of
            // inactivity when the activity plane is deliberately disabled.
            return Ok(());
        }
        for (_base, members) in groups_by_base(containers) {
            if members.iter().any(is_running) {
                if let Some(base) = group_base(&members) {
                    self.startup_quarantine.insert(base);
                }
                let report = self.stop_members(&members).await;
                if report.stop_errors > 0 {
                    tracing::warn!(
                        stop_errors = report.stop_errors,
                        "startup quarantine stop had errors; will retry"
                    );
                }
            }
        }
        Ok(())
    }

    pub async fn sweep(&mut self) -> io::Result<SweepReport> {
        if !self.startup_swept {
            self.initialize().await?;
        }
        for (base, instant) in self.activity.drain() {
            self.baselines.insert(base, instant);
        }

        let containers = self
            .docker
            .list_session_containers(&self.config.session_id)
            .await?;
        // The list round trip can take longer than the activity-report round
        // trip. Merge reports again immediately before judging expiry so a
        // concurrently active facade is not killed merely because its signal
        // arrived while Docker was being enumerated.
        for (base, instant) in self.activity.drain() {
            self.baselines.insert(base, instant);
        }
        let groups = groups_by_base(containers);
        // A group is stopped for lease reasons only on positive evidence from
        // a complete view: the record is absent, expired or held elsewhere.
        // When the view cannot be established (store error, truncated or
        // oversized listing, invalid record, timeout), absence of a record
        // proves nothing, so the whole pass is skipped and nothing is stopped.
        let lease_view = match self.lease_view().await {
            Ok(view) => view,
            Err(error) => {
                self.skipped_passes += 1;
                tracing::warn!(
                    error = %error,
                    skipped_passes = self.skipped_passes,
                    "placement lease view incomplete; skipping reaper pass without stopping anything"
                );
                return Ok(SweepReport {
                    skipped_incomplete_lease_view: true,
                    ..SweepReport::default()
                });
            }
        };
        let now = Instant::now();
        // Baselines for absent groups are useful only as a short pre-creation
        // activity buffer. Once they are older than the timeout they cannot
        // make a future generation more permissive; retaining them forever
        // would turn object-name churn into unbounded memory growth.
        let inactivity_timeout = self
            .config
            .control
            .as_ref()
            .map(|control| control.inactivity_timeout);
        self.baselines.retain(|base, last_active| {
            groups.contains_key(base)
                || inactivity_timeout
                    .is_some_and(|timeout| now.duration_since(*last_active) < timeout)
        });
        let mut report = SweepReport::default();
        for (base, members) in groups {
            let running = members.iter().filter(|member| is_running(member)).count();
            if running == 0 {
                self.startup_quarantine.remove(&base);
                continue;
            }

            if self.startup_quarantine.contains(&base) {
                let stop_report = self.stop_members(&members).await;
                report.stopped += stop_report.stopped;
                report.stop_errors += stop_report.stop_errors;
                continue;
            }

            if let Some((snapshot, holder)) = &lease_view {
                let allowed = snapshot.allows_container(
                    &base,
                    &self.config.session_id,
                    holder,
                    now_unix_ms(),
                    self.config
                        .lease_watch
                        .as_ref()
                        .map(|config| config.clock_skew_margin_ms)
                        .unwrap_or_default(),
                );
                if !allowed {
                    tracing::warn!(base = %base, "placement lease missing or not local; stopping container group");
                    let stop_report = self.stop_members(&members).await;
                    report.stopped += stop_report.stopped;
                    report.stop_errors += stop_report.stop_errors;
                    continue;
                }
            }

            if let Some(timeout) = inactivity_timeout {
                // An open monitor wait connection means workerd still owns the
                // container lifecycle. Refresh the baseline for as long as that
                // connection exists; when it closes, the last refresh ages out
                // and the bounded backstop applies. This is deliberately not a
                // substitute for workerd's setInactivityTimeout semantics.
                if self.ownership.is_owned(&base) {
                    self.baselines.insert(base.clone(), now);
                }
                let baseline = self.baselines.entry(base.clone()).or_insert(now);
                if now.duration_since(*baseline) >= timeout {
                    tracing::info!(
                        base = %base,
                        running,
                        "inactivity timeout expired; stopping container group"
                    );
                    report.expired_groups += 1;
                    let stop_report = self.stop_members(&members).await;
                    report.stopped += stop_report.stopped;
                    report.stop_errors += stop_report.stop_errors;
                }
            }
        }
        Ok(report)
    }

    async fn stop_members(&mut self, members: &[ContainerSummary]) -> SweepReport {
        let mut report = SweepReport::default();
        for member in members.iter().filter(|member| is_running(member)) {
            let target = if member.id.is_empty() {
                member.primary_name()
            } else {
                // IDs are stable across container rename/name-reuse races; a
                // name can point at a new generation by the time Docker acts.
                Some(member.id.clone())
            };
            let Some(target) = target else {
                report.stop_errors += 1;
                continue;
            };
            match self
                .docker
                .stop_container(&target, self.config.stop_grace_seconds)
                .await
            {
                Ok(()) => report.stopped += 1,
                Err(error) => {
                    report.stop_errors += 1;
                    tracing::warn!(error = %error, "reaper stop failed");
                }
            }
        }
        report
    }
}

pub async fn run_reaper<D: DockerReaperControl>(
    mut reaper: Reaper<D>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        if *shutdown.borrow() {
            return;
        }
        if !reaper.startup_swept {
            if let Err(error) = reaper.initialize().await {
                tracing::warn!(error = %error, "reaper startup sweep failed; retrying");
            }
        } else if let Err(error) = reaper.sweep().await {
            tracing::warn!(error = %error, "reaper sweep failed");
        }

        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return;
                }
            }
            _ = tokio::time::sleep(reaper.config.sweep_interval) => {}
        }
    }
}

fn groups_by_base(containers: Vec<ContainerSummary>) -> BTreeMap<String, Vec<ContainerSummary>> {
    let mut groups = BTreeMap::new();
    for container in containers {
        let Some(name) = container.primary_name() else {
            continue;
        };
        groups
            .entry(base_name(&name).to_string())
            .or_insert_with(Vec::new)
            .push(container);
    }
    groups
}

fn group_base(members: &[ContainerSummary]) -> Option<String> {
    members
        .first()
        .and_then(ContainerSummary::primary_name)
        .map(|name| base_name(&name).to_string())
}

fn base_name(name: &str) -> &str {
    name.strip_suffix("-proxy").unwrap_or(name)
}

fn is_running(container: &ContainerSummary) -> bool {
    container.state.eq_ignore_ascii_case("running")
}

/// Validate the canonical object key accepted on the control socket. `%` and
/// `/` are deliberately excluded: the key is already the canonical decoded
/// object name and must not create encoded/decoded aliases.
pub fn valid_object_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

pub fn valid_activity_base(name: &str) -> bool {
    valid_object_name(name) && !name.ends_with("-proxy")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lease::{LeaseRecordState, ObjectLeaseWatcher};

    struct FakeDocker {
        containers: Vec<ContainerSummary>,
        stop_calls: Vec<String>,
        fail_stops: usize,
    }

    impl FakeDocker {
        fn new(containers: Vec<ContainerSummary>) -> Self {
            Self {
                containers,
                stop_calls: Vec::new(),
                fail_stops: 0,
            }
        }
    }

    impl DockerReaperControl for FakeDocker {
        async fn list_session_containers(
            &mut self,
            _session_id: &str,
        ) -> io::Result<Vec<ContainerSummary>> {
            Ok(self.containers.clone())
        }

        async fn stop_container(&mut self, name: &str, _grace_seconds: u64) -> io::Result<()> {
            if self.fail_stops > 0 {
                self.fail_stops -= 1;
                return Err(io::Error::other("injected stop failure"));
            }
            self.stop_calls.push(name.to_string());
            for container in &mut self.containers {
                if container.id == name || container.primary_name().as_deref() == Some(name) {
                    container.state = "exited".to_string();
                }
            }
            Ok(())
        }
    }

    struct StaticLeaseWatcher {
        snapshot: Option<LeaseSnapshot>,
        fail: bool,
    }

    #[async_trait::async_trait]
    impl LeaseWatcher for StaticLeaseWatcher {
        async fn snapshot(&mut self) -> io::Result<LeaseSnapshot> {
            if self.fail {
                return Err(io::Error::other("lease store unavailable"));
            }
            Ok(self.snapshot.clone().unwrap_or_default())
        }
    }

    fn lease_config() -> LeaseWatchConfig {
        LeaseWatchConfig {
            store: crate::LeaseStoreConfig::Fs {
                root: PathBuf::from("/tmp/leases"),
            },
            holder_id: "local".to_string(),
            holder_id_file: None,
            clock_skew_margin_ms: 100,
        }
    }

    fn lease_snapshot(class: &str, holder: &str) -> LeaseSnapshot {
        let mut records = BTreeMap::new();
        records.insert(
            class.to_string(),
            LeaseRecordState {
                holder: holder.to_string(),
                expires_at_ms: u64::MAX / 2,
            },
        );
        LeaseSnapshot { records }
    }

    fn container(name: &str, state: &str) -> ContainerSummary {
        ContainerSummary {
            id: format!("id-{name}"),
            names: vec![format!("/{name}")],
            state: state.to_string(),
            session_label: Some("session".to_string()),
        }
    }

    fn test_control_auth() -> ControlAuthConfig {
        ControlAuthConfig {
            tenant_id: "tenant:test".to_string(),
            secret: of_securefs::parse_service_secret(
                b"0123456789abcdef0123456789abcdef",
                of_securefs::SecretPurpose::ServiceHmac,
            )
            .unwrap(),
        }
    }

    fn config(timeout_ms: u64) -> ReaperConfig {
        ReaperConfig {
            control: Some(ReaperControlConfig {
                listen_path: PathBuf::from("/tmp/control.sock"),
                inactivity_timeout: Duration::from_millis(timeout_ms),
                max_body_bytes: 1024,
                auth: test_control_auth(),
            }),
            session_id: "session".to_string(),
            sweep_interval: Duration::from_millis(10),
            stop_grace_seconds: 1,
            lease_watch: None,
        }
    }

    fn reaper(docker: FakeDocker, timeout_ms: u64) -> Reaper<FakeDocker> {
        Reaper::new(docker, config(timeout_ms), ActivityTracker::default())
    }

    #[tokio::test]
    async fn startup_quarantine_stops_preexisting_running_pair_once() {
        let docker = FakeDocker::new(vec![
            container("app", "running"),
            container("app-proxy", "running"),
        ]);
        let mut reaper = reaper(docker, 60_000);

        reaper.initialize().await.unwrap();
        assert_eq!(reaper.docker.stop_calls, vec!["id-app", "id-app-proxy"]);

        let report = reaper.sweep().await.unwrap();
        assert_eq!(report.stopped, 0);
        assert!(reaper.startup_quarantine.is_empty());
    }

    #[tokio::test]
    async fn inactive_new_pair_is_stopped_after_timeout() {
        let docker = FakeDocker::new(Vec::new());
        let mut reaper = reaper(docker, 1_000);
        reaper.initialize().await.unwrap();
        reaper.docker.containers = vec![
            container("app", "running"),
            container("app-proxy", "running"),
        ];

        let first = reaper.sweep().await.unwrap();
        assert_eq!(first.stopped, 0);
        let baseline = Instant::now() - Duration::from_secs(2);
        reaper.baselines.insert("app".to_string(), baseline);

        let second = reaper.sweep().await.unwrap();
        assert_eq!(second.expired_groups, 1);
        assert_eq!(second.stopped, 2);
        assert_eq!(reaper.docker.stop_calls, vec!["id-app", "id-app-proxy"]);
    }

    #[tokio::test]
    async fn activity_report_refreshes_inactivity_baseline() {
        let docker = FakeDocker::new(Vec::new());
        let activity = ActivityTracker::default();
        let mut reaper = Reaper::new(docker, config(1_000), activity.clone());
        reaper.initialize().await.unwrap();
        reaper.docker.containers = vec![container("app", "running")];

        assert_eq!(reaper.sweep().await.unwrap().stopped, 0);
        reaper
            .baselines
            .insert("app".to_string(), Instant::now() - Duration::from_secs(2));
        activity.record("app");
        assert_eq!(activity.len(), 1);

        let report = reaper.sweep().await.unwrap();
        assert_eq!(report.stopped, 0);
        assert!(reaper.docker.stop_calls.is_empty());
    }

    #[tokio::test]
    async fn foreign_placement_lease_stops_container_immediately() {
        let actor = "a".repeat(64);
        let base = format!("workerd-session-class-{actor}");
        let docker = FakeDocker::new(Vec::new());
        let mut cfg = config(60_000);
        cfg.lease_watch = Some(lease_config());
        let mut reaper = Reaper::new(docker, cfg, ActivityTracker::default()).with_lease_watcher(
            Box::new(StaticLeaseWatcher {
                snapshot: Some(lease_snapshot("class", "remote")),
                fail: false,
            }),
        );
        reaper.initialize().await.unwrap();
        reaper.docker.containers = vec![
            container(&base, "running"),
            container(&format!("{base}-proxy"), "running"),
        ];

        let report = reaper.sweep().await.unwrap();
        assert_eq!(report.stopped, 2);
        assert_eq!(
            reaper.docker.stop_calls,
            vec![format!("id-{base}"), format!("id-{base}-proxy")]
        );
    }

    #[tokio::test]
    async fn lease_store_failure_skips_pass_without_stopping() {
        let actor = "a".repeat(64);
        let base = format!("workerd-session-class-{actor}");
        let docker = FakeDocker::new(Vec::new());
        let mut cfg = config(1_000);
        cfg.lease_watch = Some(lease_config());
        let mut reaper = Reaper::new(docker, cfg, ActivityTracker::default()).with_lease_watcher(
            Box::new(StaticLeaseWatcher {
                snapshot: None,
                fail: true,
            }),
        );
        reaper.initialize().await.unwrap();
        reaper.docker.containers = vec![
            container(&base, "running"),
            container(&format!("{base}-proxy"), "running"),
            container("app", "running"),
        ];
        // Even a group whose inactivity timeout has expired is left alone:
        // the pass is skipped as a whole.
        reaper
            .baselines
            .insert("app".to_string(), Instant::now() - Duration::from_secs(2));

        let report = reaper.sweep().await.unwrap();
        assert_eq!(
            report,
            SweepReport {
                skipped_incomplete_lease_view: true,
                ..SweepReport::default()
            }
        );
        assert!(reaper.docker.stop_calls.is_empty());
        assert_eq!(reaper.skipped_passes, 1);
        let report = reaper.sweep().await.unwrap();
        assert!(report.skipped_incomplete_lease_view);
        assert!(reaper.docker.stop_calls.is_empty());
        assert_eq!(reaper.skipped_passes, 2);

        // Once a complete view shows the lease held elsewhere, the group is
        // stopped on that positive evidence.
        reaper.lease_watcher = Some(Box::new(StaticLeaseWatcher {
            snapshot: Some(lease_snapshot("class", "remote")),
            fail: false,
        }));
        let report = reaper.sweep().await.unwrap();
        assert!(!report.skipped_incomplete_lease_view);
        assert_eq!(report.stopped, 3);
        assert_eq!(reaper.skipped_passes, 2);
    }

    #[tokio::test]
    async fn object_store_list_error_stops_nothing() {
        let actor = "a".repeat(64);
        let base = format!("workerd-session-class-{actor}");
        let store = Arc::new(of_objstore::MemoryStore::new());
        store.inject_list_failures(vec![of_objstore::StoreError::unavailable(
            true,
            "injected list failure",
        )]);
        let docker = FakeDocker::new(Vec::new());
        let mut cfg = config(60_000);
        cfg.control = None;
        cfg.lease_watch = Some(lease_config());
        let mut reaper = Reaper::new(docker, cfg, ActivityTracker::default())
            .with_lease_watcher(Box::new(ObjectLeaseWatcher::new(store)));
        reaper.initialize().await.unwrap();
        reaper.docker.containers = vec![
            container(&base, "running"),
            container(&format!("{base}-proxy"), "running"),
        ];

        let report = reaper.sweep().await.unwrap();
        assert!(report.skipped_incomplete_lease_view);
        assert_eq!(report.stopped, 0);
        assert!(reaper.docker.stop_calls.is_empty());

        // The injected failure is consumed: the next listing is complete and
        // shows no placement record for the class, so the group is reaped.
        let report = reaper.sweep().await.unwrap();
        assert!(!report.skipped_incomplete_lease_view);
        assert_eq!(report.stopped, 2);
    }

    #[tokio::test]
    async fn lease_view_timeout_skips_pass() {
        struct HangingLeaseWatcher;

        #[async_trait::async_trait]
        impl LeaseWatcher for HangingLeaseWatcher {
            async fn snapshot(&mut self) -> io::Result<LeaseSnapshot> {
                std::future::pending().await
            }
        }

        let actor = "a".repeat(64);
        let base = format!("workerd-session-class-{actor}");
        let docker = FakeDocker::new(Vec::new());
        let mut cfg = config(60_000);
        cfg.lease_watch = Some(lease_config());
        let mut reaper = Reaper::new(docker, cfg, ActivityTracker::default())
            .with_lease_watcher(Box::new(HangingLeaseWatcher));
        reaper.lease_view_timeout = Duration::from_millis(20);
        reaper.initialize().await.unwrap();
        reaper.docker.containers = vec![container(&base, "running")];

        let report = reaper.sweep().await.unwrap();
        assert!(report.skipped_incomplete_lease_view);
        assert!(reaper.docker.stop_calls.is_empty());
        assert_eq!(reaper.skipped_passes, 1);
    }

    #[tokio::test]
    async fn complete_view_reaps_expired_and_missing_leases_only() {
        let actor = "a".repeat(64);
        let kept = format!("workerd-session-kept-{actor}");
        let expired = format!("workerd-session-expired-{actor}");
        let missing = format!("workerd-session-missing-{actor}");
        let store = Arc::new(of_objstore::MemoryStore::new());
        let far = u64::MAX / 2;
        for (class, holder, expires_at_ms) in [("kept", "local", far), ("expired", "local", 1)] {
            of_objstore::ObjectStore::put(
                store.as_ref(),
                &format!("do/{class}/placement"),
                format!(r#"{{"holder":"{holder}","expires_at_ms":{expires_at_ms}}}"#).as_bytes(),
            )
            .await
            .unwrap();
        }
        // Data objects for a class whose lease record is gone.
        of_objstore::ObjectStore::put(store.as_ref(), "do/missing/3/snap-1.json", b"x")
            .await
            .unwrap();
        let docker = FakeDocker::new(Vec::new());
        let mut cfg = config(60_000);
        cfg.control = None;
        cfg.lease_watch = Some(lease_config());
        let mut reaper = Reaper::new(docker, cfg, ActivityTracker::default())
            .with_lease_watcher(Box::new(ObjectLeaseWatcher::new(store)));
        reaper.initialize().await.unwrap();
        reaper.docker.containers = vec![
            container(&kept, "running"),
            container(&expired, "running"),
            container(&missing, "running"),
        ];

        let report = reaper.sweep().await.unwrap();
        assert!(!report.skipped_incomplete_lease_view);
        assert_eq!(report.stopped, 2);
        assert_eq!(
            reaper.docker.stop_calls,
            vec![format!("id-{expired}"), format!("id-{missing}")]
        );
    }

    #[tokio::test]
    async fn local_placement_lease_keeps_container_eligible_for_activity_timeout() {
        let actor = "a".repeat(64);
        let base = format!("workerd-session-class-{actor}");
        let docker = FakeDocker::new(Vec::new());
        let mut cfg = config(60_000);
        cfg.lease_watch = Some(lease_config());
        let mut reaper = Reaper::new(docker, cfg, ActivityTracker::default()).with_lease_watcher(
            Box::new(StaticLeaseWatcher {
                snapshot: Some(lease_snapshot("class", "local")),
                fail: false,
            }),
        );
        reaper.initialize().await.unwrap();
        reaper.docker.containers = vec![container(&base, "running")];

        let report = reaper.sweep().await.unwrap();
        assert_eq!(report.stopped, 0);
        assert!(reaper.docker.stop_calls.is_empty());
    }

    #[tokio::test]
    async fn lease_only_mode_reclaims_without_control_plane_or_startup_quarantine() {
        let actor = "a".repeat(64);
        let base = format!("workerd-session-class-{actor}");
        let docker = FakeDocker::new(vec![
            container(&base, "running"),
            container(&format!("{base}-proxy"), "running"),
        ]);
        let mut cfg = config(60_000);
        cfg.control = None;
        cfg.lease_watch = Some(lease_config());
        let mut reaper = Reaper::new(docker, cfg, ActivityTracker::default()).with_lease_watcher(
            Box::new(StaticLeaseWatcher {
                snapshot: Some(lease_snapshot("class", "local")),
                fail: false,
            }),
        );

        // A proxy restart must not kill a healthy, locally leased generation
        // merely because no activity baseline exists. Inactivity evidence is
        // unavailable in lease-only mode by design.
        reaper.initialize().await.unwrap();
        assert!(reaper.docker.stop_calls.is_empty());
        let report = reaper.sweep().await.unwrap();
        assert_eq!(report.stopped, 0);
        assert_eq!(report.expired_groups, 0);

        // The same lease-only reaper still fails closed when the placement
        // holder moves away.
        reaper.lease_watcher = Some(Box::new(StaticLeaseWatcher {
            snapshot: Some(lease_snapshot("class", "remote")),
            fail: false,
        }));
        let report = reaper.sweep().await.unwrap();
        assert_eq!(report.stopped, 2);
        assert_eq!(
            reaper.docker.stop_calls,
            vec![format!("id-{base}"), format!("id-{base}-proxy")]
        );
    }

    #[test]
    fn reaper_requires_a_truthful_reclamation_plane() {
        let mut cfg = config(60_000);
        cfg.control = None;
        cfg.lease_watch = None;
        assert!(cfg.validate().is_err());
    }

    #[tokio::test]
    async fn stop_failure_is_observed_and_retried() {
        let docker = FakeDocker::new(Vec::new());
        let mut reaper = reaper(docker, 1_000);
        reaper.initialize().await.unwrap();
        reaper.docker.containers = vec![container("app", "running")];
        assert_eq!(reaper.sweep().await.unwrap().stopped, 0);
        reaper
            .baselines
            .insert("app".to_string(), Instant::now() - Duration::from_secs(2));
        reaper.docker.fail_stops = 1;

        let failed = reaper.sweep().await.unwrap();
        assert_eq!(failed.expired_groups, 1);
        assert_eq!(failed.stopped, 0);
        assert_eq!(failed.stop_errors, 1);
        assert!(reaper.docker.stop_calls.is_empty());

        let retried = reaper.sweep().await.unwrap();
        assert_eq!(retried.stopped, 1);
        assert_eq!(retried.stop_errors, 0);
        assert_eq!(reaper.docker.stop_calls, vec!["id-app"]);
    }

    #[tokio::test]
    async fn absent_expired_activity_baseline_is_evicted() {
        let docker = FakeDocker::new(Vec::new());
        let activity = ActivityTracker::default();
        let mut reaper = Reaper::new(docker, config(1_000), activity.clone());
        reaper.initialize().await.unwrap();
        activity.record("not-created-yet");
        assert_eq!(reaper.sweep().await.unwrap().stopped, 0);
        assert!(reaper.baselines.contains_key("not-created-yet"));

        reaper.baselines.insert(
            "not-created-yet".to_string(),
            Instant::now() - Duration::from_secs(2),
        );
        assert_eq!(reaper.sweep().await.unwrap().stopped, 0);
        assert!(!reaper.baselines.contains_key("not-created-yet"));
    }

    #[tokio::test]
    async fn live_monitor_ownership_refreshes_backstop_baseline() {
        let docker = FakeDocker::new(Vec::new());
        let ownership = OwnershipTracker::default();
        let mut reaper = Reaper::new(docker, config(1_000), ActivityTracker::default())
            .with_ownership(ownership.clone());
        reaper.initialize().await.unwrap();
        reaper.docker.containers = vec![container("app", "running")];
        let guard = ownership.acquire("app");

        assert_eq!(reaper.sweep().await.unwrap().stopped, 0);
        reaper
            .baselines
            .insert("app".to_string(), Instant::now() - Duration::from_secs(2));
        assert_eq!(reaper.sweep().await.unwrap().stopped, 0);
        assert!(reaper.docker.stop_calls.is_empty());

        drop(guard);
        reaper
            .baselines
            .insert("app".to_string(), Instant::now() - Duration::from_secs(2));
        let expired = reaper.sweep().await.unwrap();
        assert_eq!(expired.stopped, 1);
        assert_eq!(reaper.docker.stop_calls, vec!["id-app"]);
    }

    #[test]
    fn ownership_guard_counts_duplicate_monitor_connections() {
        let tracker = OwnershipTracker::default();
        let first = tracker.acquire("app");
        let second = tracker.acquire("app");
        assert!(tracker.is_owned("app"));
        drop(first);
        assert!(tracker.is_owned("app"));
        drop(second);
        assert!(!tracker.is_owned("app"));
        assert_eq!(tracker.len(), 0);
    }

    #[test]
    fn object_name_validation_rejects_aliases_and_sidecar_suffix() {
        assert!(valid_activity_base("workerd-session-class-abc"));
        assert!(!valid_activity_base("workerd-session-class-abc-proxy"));
        assert!(!valid_activity_base("encoded%2Fname"));
        assert!(!valid_activity_base("bad/name"));
        assert!(!valid_activity_base(""));
    }
}
