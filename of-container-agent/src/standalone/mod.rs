//! `of-container-runner`: long-lived standalone containers (design §4.2).
//!
//! The runner is the only consumer of `<standalone.dir>/assignment.json`
//! (written by cell-controller after verifying `compute.desired`). It owns:
//!
//! - per-network bridges `ofn-<hash>` with runner IPAM ([`ipam`]),
//! - the host firewall for those bridges ([`crate::firewall::standalone`]),
//! - the Docker create body for every instance ([`create`]), asserted by
//!   [`crate::policy::assert_standalone_create`] before it reaches Docker,
//! - incremental, start-before-stop reconcile keyed by `deploymentId`
//!   ([`reconcile`]). Host-level runtime/quota changes roll through apps in
//!   throttled waves instead. A recreate never removes or recreates a data
//!   volume; only the per-instance secret volume is released. The container's
//!   own writable layer is discarded on every recreate, exactly as on a
//!   redeploy, so persistent state must live in a declared volume.
//! - per container×port unix sockets forwarding to ready replicas
//!   ([`proxy`]),
//! - `status.json` ([`status`]),
//! - the project gateway's read-only map ([`gateway`]).
//!
//! It never publishes a host port and opens no TCP listener.

pub mod create;
pub mod docker;
pub mod exec;
pub mod exec_helper;
pub mod gateway;
pub mod health;
pub mod inputs;
pub mod ipam;
pub mod logs;
pub mod migration_prepare;
pub mod model;
mod mounts;
pub mod naming;
pub mod proxy;
pub mod public_tcp;
pub mod reconcile;
pub mod status;
pub mod tar;
pub mod usage;
pub mod volume_backup;
pub mod volume_restore;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub use crate::firewall::standalone::{
    FirewallApi, FirewallNetwork, NoFirewall, StandaloneFirewall,
};

/// File names inside `<standalone.dir>`.
pub const ASSIGNMENT_FILE: &str = "assignment.json";
pub const STATUS_FILE: &str = "status.json";
pub const IPAM_FILE: &str = "ipam.json";

/// Deployment mode (design §8.1). Multi-tenant hosts must isolate tenants
/// with gVisor; `runc` is only acceptable when a single owner runs every
/// workload on the host and the installer explicitly opted in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    SingleOwner,
    MultiTenant,
}

#[derive(Clone, Debug)]
pub struct RunnerConfig {
    pub standalone_dir: PathBuf,
    /// Directory holding cell-controller's `render-inputs.json` and
    /// `container-registry-credentials.json`.
    pub render_inputs_dir: PathBuf,
    /// Operator-provisioned age restore identities, one 0600 file per
    /// recipient public key. `None` means this runner cannot decrypt restore
    /// archives: it must not advertise `restore-runner.json`.
    pub restore_identity_dir: Option<PathBuf>,
    pub runtime_dir: PathBuf,
    pub docker_socket: PathBuf,
    /// Group (of-host) granted access to the per-port socket dirs.
    pub socket_gid: Option<u32>,
    pub mode: Mode,
    /// OCI runtime for tenant containers (`runsc` unless single-owner +
    /// explicit opt-in).
    pub runtime: String,
    pub subnet_pool: ipam::Pool,
    /// Pass `StorageOpt.size` (needs overlay2 on xfs with pquota). Off by
    /// default: Docker rejects the create on filesystems without quota
    /// support, and an unenforced `diskMb` is surfaced instead (§8.3).
    pub enforce_disk_quota: bool,
    pub reconcile_interval: Duration,
    pub pull_timeout: Duration,
    /// Stop grace when an instance is retired (rollout, scale-down, delete).
    /// Docker sends the image's own StopSignal first and only SIGKILLs once
    /// this elapses, so a slow-shutting-down entrypoint (database flush,
    /// first-boot initialization) is not cut off mid-write. A container that
    /// exits right away is never held back by the timeout.
    pub stop_grace: Duration,
    /// Stop grace for a container with volumes when it is recreated only
    /// because host-level runtime/quota settings changed. Docker still uses
    /// the image's own StopSignal; this only extends how long it may shut down.
    pub volume_stop_grace: Duration,
    /// Stateless host-setting migrations allowed in flight at once. Host
    /// migrations of volume containers are always serialized (one at a time):
    /// their old writer is already down while the replacement starts.
    pub host_rollout_concurrency: usize,
    /// Apply host firewall rules. Disabled only for local development.
    pub manage_firewall: bool,
    /// Resolvers handed to containers (empty = Docker's embedded DNS).
    /// Ignored while the project gateway is enabled: containers then
    /// resolve through their network's gateway address.
    pub dns: Vec<std::net::Ipv4Addr>,
    /// Directory for `of-container-gateway`'s map (`None` = no gateway).
    pub gateway_map_dir: Option<PathBuf>,
    /// Directory for `of-tcp-ingress`'s `public-tcp.json` (`None` = public
    /// TCP not enabled on this cell; exposures report `unavailable`).
    pub public_tcp_dir: Option<PathBuf>,
    /// `of-tcp-ingress`'s `public-tcp-status.json` (read-only here).
    pub public_tcp_status_file: Option<PathBuf>,
    /// Readiness delay for containers without a health check.
    pub default_start_grace: Duration,
}

pub const ALLOWED_RUNTIMES: [&str; 2] = ["runsc", "runc"];

impl RunnerConfig {
    /// Startup self-check (S10): fail closed instead of starting a runner
    /// whose containers would not meet the isolation promise.
    pub fn validate(&self) -> Result<(), String> {
        if !ALLOWED_RUNTIMES.contains(&self.runtime.as_str()) {
            return Err(format!("unsupported runtime {}", self.runtime));
        }
        if self.host_rollout_concurrency == 0 {
            return Err("host rollout concurrency must be non-zero".into());
        }
        if self.mode == Mode::MultiTenant && self.runtime != "runsc" {
            return Err("multi-tenant mode requires the runsc runtime".into());
        }
        for (label, path) in [
            ("standalone dir", &self.standalone_dir),
            ("render inputs dir", &self.render_inputs_dir),
            ("runtime dir", &self.runtime_dir),
            ("docker socket", &self.docker_socket),
        ]
        .into_iter()
        .chain(
            self.gateway_map_dir
                .as_ref()
                .map(|dir| ("gateway map dir", dir)),
        )
        .chain(
            self.public_tcp_dir
                .as_ref()
                .map(|dir| ("public tcp dir", dir)),
        )
        .chain(
            self.public_tcp_status_file
                .as_ref()
                .map(|file| ("public tcp status file", file)),
        )
        .chain(
            self.restore_identity_dir
                .as_ref()
                .map(|dir| ("restore identity dir", dir)),
        ) {
            if !path.is_absolute() {
                return Err(format!("{label} must be absolute"));
            }
        }
        if let Some(dir) = &self.restore_identity_dir {
            if !dir.is_dir() {
                return Err("restore identity dir does not exist or is not a directory".into());
            }
            if std::fs::read_dir(dir).is_err() {
                return Err("restore identity dir is not readable".into());
            }
        }
        Ok(())
    }
}

fn restore_identity_dir_usable(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.filter_map(Result::ok).any(|entry| {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            return false;
        };
        // A directory is not proof of end-to-end restore wiring. At least one
        // recipient-named file must load as the exact matching age identity
        // with the runner-only secret ownership/mode enforced by securefs.
        volume_restore::load_identity(dir, &name).is_ok()
    })
}

/// Keep the controller-facing readiness marker tied to the identity wiring,
/// not merely to the runner binary generation. The controller and runner can
/// start in either order, and an operator can remove or replace the mount at
/// runtime; a stale marker must not keep `containerVolumeRestore` on when no
/// secret can ever be loaded.
fn sync_restore_marker(config: &RunnerConfig) {
    let marker = volume_restore::dir(&config.standalone_dir).join(volume_restore::RUNNER_MARKER);
    let usable = config
        .restore_identity_dir
        .as_deref()
        .is_some_and(restore_identity_dir_usable);
    if usable {
        if !marker.exists() {
            if let Err(error) = volume_restore::write_marker(&config.standalone_dir) {
                tracing::warn!(%error, "volume restore support marker not written");
            }
        }
    } else if marker.exists() {
        if let Err(error) = std::fs::remove_file(&marker) {
            tracing::warn!(%error, "stale volume restore support marker not removed");
        }
    }
}

/// Run the reconcile loop until `shutdown` resolves. Instances keep running
/// across a runner restart; the next runner adopts them by label.
pub async fn run(
    config: RunnerConfig,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<(), String> {
    config.validate()?;
    let control = crate::DockerControl::new(config.docker_socket.clone(), Duration::from_secs(5));
    let docker = docker::RealDocker::new(control.clone(), config.pull_timeout);
    // Log collection and usage sampling run beside reconcile so a slow logs
    // read or stats call never delays convergence (and vice versa).
    let mut collector = logs::Collector::new(
        docker::RealDocker::new(control.clone(), config.pull_timeout),
        &config.standalone_dir,
        &config.render_inputs_dir,
    );
    let log_interval = config.reconcile_interval;
    let log_task = tokio::spawn(async move {
        loop {
            collector.tick(Instant::now()).await;
            tokio::time::sleep(log_interval).await;
        }
    });
    let usage_docker = docker::RealDocker::new(control, config.pull_timeout);
    let usage_dir = config.standalone_dir.clone();
    let usage_task = tokio::spawn(async move { usage::run_loop(usage_docker, &usage_dir).await });
    let result = serve_with_firewall(config, docker, shutdown).await;
    log_task.abort();
    usage_task.abort();
    result
}

async fn serve_with_firewall(
    config: RunnerConfig,
    docker: docker::RealDocker,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<(), String> {
    if config.manage_firewall {
        serve(config, docker, StandaloneFirewall::default(), shutdown).await
    } else {
        tracing::warn!("host firewall management disabled (development only)");
        serve(config, docker, NoFirewall, shutdown).await
    }
}

async fn serve<F: FirewallApi>(
    config: RunnerConfig,
    docker: docker::RealDocker,
    firewall: F,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<(), String> {
    let interval = config.reconcile_interval;
    if let Err(error) = volume_backup::write_marker(&config.standalone_dir) {
        tracing::warn!(%error, "volume backup support marker not written");
    }
    if let Err(error) = migration_prepare::write_marker(&config.standalone_dir) {
        tracing::warn!(%error, "container migration prepare support marker not written");
    }
    // The restore marker means both halves are actually available here: the
    // code path and a readable operator-provisioned identity directory. It is
    // re-synchronized below because either process can start first and because
    // a stale marker must not survive removal of that directory.
    sync_restore_marker(&config);
    let marker_config = config.clone();
    let mut runner = reconcile::Runner::new(config, docker, firewall, health::NetProber)?;
    let exec_helper_present = runner.exec_helper_present();
    if !exec_helper_present {
        tracing::warn!("mediated exec helper missing; filesystem exec support is not advertised");
    }
    if let Err(error) = exec::write_marker(&marker_config.standalone_dir, exec_helper_present) {
        tracing::warn!(%error, "container exec support marker not written");
    }
    tokio::pin!(shutdown);
    loop {
        sync_restore_marker(&marker_config);
        runner.tick(Instant::now()).await;
        runner.tick_backups(Instant::now()).await;
        runner.tick_restores(Instant::now()).await;
        runner.tick_execs(Instant::now()).await;
        runner.tick_migration_prepares(Instant::now()).await;
        tokio::select! {
            _ = &mut shutdown => return Ok(()),
            _ = tokio::time::sleep(interval) => {}
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn config(mode: Mode, runtime: &str) -> RunnerConfig {
        RunnerConfig {
            standalone_dir: "/var/lib/openflare/standalone".into(),
            render_inputs_dir: "/var/lib/openflare/inputs".into(),
            restore_identity_dir: None,
            runtime_dir: "/run/openflare/containers".into(),
            docker_socket: "/var/run/docker.sock".into(),
            socket_gid: None,
            mode,
            runtime: runtime.into(),
            subnet_pool: ipam::Pool::default(),
            enforce_disk_quota: false,
            reconcile_interval: Duration::from_secs(2),
            pull_timeout: Duration::from_secs(600),
            stop_grace: Duration::from_secs(10),
            volume_stop_grace: Duration::from_secs(60),
            host_rollout_concurrency: 4,
            manage_firewall: true,
            dns: vec![],
            gateway_map_dir: None,
            public_tcp_dir: None,
            public_tcp_status_file: None,
            default_start_grace: Duration::from_secs(5),
        }
    }

    #[test]
    fn multi_tenant_refuses_runc() {
        assert!(config(Mode::MultiTenant, "runc").validate().is_err());
        assert!(config(Mode::MultiTenant, "runsc").validate().is_ok());
        assert!(config(Mode::SingleOwner, "runc").validate().is_ok());
        assert!(config(Mode::SingleOwner, "kata").validate().is_err());
    }

    #[test]
    fn configured_restore_identity_dir_must_exist_and_be_readable() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut cfg = config(Mode::MultiTenant, "runsc");
        cfg.restore_identity_dir = Some(tmp.path().join("missing"));
        assert!(cfg.validate().is_err());
        let identities = tmp.path().join("ids");
        std::fs::create_dir(&identities).unwrap();
        cfg.restore_identity_dir = Some(identities);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn restore_marker_tracks_identity_directory_liveness() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut cfg = config(Mode::MultiTenant, "runsc");
        cfg.standalone_dir = tmp.path().join("standalone");
        let identities = tmp.path().join("ids");
        std::fs::create_dir(&identities).unwrap();
        cfg.restore_identity_dir = Some(identities.clone());
        let marker = volume_restore::dir(&cfg.standalone_dir).join(volume_restore::RUNNER_MARKER);

        sync_restore_marker(&cfg);
        assert!(
            !marker.exists(),
            "an empty identity directory advertised restore support"
        );

        use age::secrecy::ExposeSecret;
        let identity = age::x25519::Identity::generate();
        let key = identities.join(identity.to_public().to_string());
        std::fs::write(&key, format!("{}\n", identity.to_string().expose_secret())).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        sync_restore_marker(&cfg);
        assert!(marker.exists(), "usable identity wiring did not advertise");

        std::fs::remove_dir_all(&identities).unwrap();
        sync_restore_marker(&cfg);
        assert!(
            !marker.exists(),
            "removed identity wiring left a stale marker"
        );

        cfg.restore_identity_dir = None;
        sync_restore_marker(&cfg);
        assert!(!marker.exists());
    }
}
