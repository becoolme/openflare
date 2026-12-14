//! `of-container-runner` command-line entrypoint (standalone containers).
//!
//! Installer argv (contract, PR 7):
//! `of-container-runner --assignment-dir /run/openflare/standalone
//!  --render-inputs-dir /run/of/render-inputs --runtime-dir /run/openflare/containers
//!  --docker-socket /var/run/docker.sock --runtime runsc|runc [--allow-runc-single-owner]`

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use of_container_agent::standalone::{ipam::Pool, run, Mode, RunnerConfig};

const USAGE: &str = "usage: of-container-runner --assignment-dir DIR --render-inputs-dir DIR
  [--runtime-dir DIR (default /run/openflare/containers)]
  [--docker-socket PATH (default /var/run/docker.sock)]
  [--runtime runsc|runc (default runsc)] [--allow-runc-single-owner]
  [--socket-gid GID] [--subnet-pool CIDR (default 10.200.0.0/16)]
  [--dns IPV4]... [--gateway-map-dir DIR]
  [--public-tcp-dir DIR] [--public-tcp-status-file PATH] [--restore-identity-dir DIR]
  [--enforce-disk-quota] [--reconcile-interval-secs N]
  [--host-rollout-concurrency N (default 4)] [--volume-stop-grace-secs N (default 60)]
  [--stop-grace-secs N (default 60)]
  [--no-firewall (development only)]";

enum Parsed {
    Run(Box<RunnerConfig>),
    Help,
}

fn parse_args(args: &[String]) -> Result<Parsed, String> {
    let mut assignment_dir: Option<PathBuf> = None;
    let mut render_inputs_dir: Option<PathBuf> = None;
    let mut runtime_dir = PathBuf::from("/run/openflare/containers");
    let mut docker_socket = PathBuf::from("/var/run/docker.sock");
    let mut runtime = "runsc".to_string();
    let mut allow_runc = false;
    let mut socket_gid = None;
    let mut subnet_pool = Pool::default();
    let mut dns = Vec::new();
    let mut gateway_map_dir: Option<PathBuf> = None;
    let mut public_tcp_dir: Option<PathBuf> = None;
    let mut public_tcp_status_file: Option<PathBuf> = None;
    let mut restore_identity_dir: Option<PathBuf> = None;
    let mut enforce_disk_quota = false;
    let mut manage_firewall = true;
    let mut reconcile_interval = Duration::from_secs(2);
    let mut host_rollout_concurrency = 4usize;
    let mut volume_stop_grace = Duration::from_secs(60);
    let mut stop_grace = Duration::from_secs(60);

    let mut iter = args.iter().skip(1);
    while let Some(flag) = iter.next() {
        let mut value = || {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match flag.as_str() {
            "-h" | "--help" => return Ok(Parsed::Help),
            "--assignment-dir" => assignment_dir = Some(value()?.into()),
            "--render-inputs-dir" => render_inputs_dir = Some(value()?.into()),
            "--runtime-dir" => runtime_dir = value()?.into(),
            "--docker-socket" => docker_socket = value()?.into(),
            "--runtime" => runtime = value()?,
            "--allow-runc-single-owner" => allow_runc = true,
            "--socket-gid" => {
                socket_gid = Some(
                    value()?
                        .parse::<u32>()
                        .map_err(|_| "--socket-gid must be a number".to_string())?,
                )
            }
            "--subnet-pool" => subnet_pool = Pool::parse(&value()?)?,
            "--dns" => dns.push(
                value()?
                    .parse::<Ipv4Addr>()
                    .map_err(|_| "--dns must be an IPv4 address".to_string())?,
            ),
            "--gateway-map-dir" => gateway_map_dir = Some(value()?.into()),
            "--public-tcp-dir" => public_tcp_dir = Some(value()?.into()),
            "--public-tcp-status-file" => public_tcp_status_file = Some(value()?.into()),
            "--restore-identity-dir" => restore_identity_dir = Some(value()?.into()),
            "--enforce-disk-quota" => enforce_disk_quota = true,
            "--no-firewall" => manage_firewall = false,
            "--reconcile-interval-secs" => {
                let secs = value()?
                    .parse::<u64>()
                    .ok()
                    .filter(|s| (1..=60).contains(s))
                    .ok_or("--reconcile-interval-secs must be 1..=60")?;
                reconcile_interval = Duration::from_secs(secs);
            }
            "--host-rollout-concurrency" => {
                host_rollout_concurrency = value()?
                    .parse::<usize>()
                    .ok()
                    .filter(|n| (1..=64).contains(n))
                    .ok_or("--host-rollout-concurrency must be 1..=64")?;
            }
            "--volume-stop-grace-secs" => {
                let secs = value()?
                    .parse::<u64>()
                    .ok()
                    .filter(|s| (1..=3600).contains(s))
                    .ok_or("--volume-stop-grace-secs must be 1..=3600")?;
                volume_stop_grace = Duration::from_secs(secs);
            }
            "--stop-grace-secs" => {
                let secs = value()?
                    .parse::<u64>()
                    .ok()
                    .filter(|s| (1..=3600).contains(s))
                    .ok_or("--stop-grace-secs must be 1..=3600")?;
                stop_grace = Duration::from_secs(secs);
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let mode = match (runtime.as_str(), allow_runc) {
        ("runc", false) => return Err(
            "--runtime runc requires --allow-runc-single-owner (multi-tenant hosts must use runsc)"
                .into(),
        ),
        (_, true) => Mode::SingleOwner,
        _ => Mode::MultiTenant,
    };
    let config = RunnerConfig {
        standalone_dir: assignment_dir.ok_or("--assignment-dir is required")?,
        render_inputs_dir: render_inputs_dir.ok_or("--render-inputs-dir is required")?,
        runtime_dir,
        docker_socket,
        socket_gid,
        mode,
        runtime,
        subnet_pool,
        enforce_disk_quota,
        reconcile_interval,
        pull_timeout: Duration::from_secs(600),
        stop_grace,
        volume_stop_grace,
        host_rollout_concurrency,
        manage_firewall,
        dns,
        gateway_map_dir,
        public_tcp_dir,
        public_tcp_status_file,
        restore_identity_dir,
        default_start_grace: Duration::from_secs(5),
    };
    config.validate()?;
    Ok(Parsed::Run(Box::new(config)))
}

async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let Ok(mut term) = signal(SignalKind::terminate()) else {
        let _ = tokio::signal::ctrl_c().await;
        return;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let config = match parse_args(&args) {
        Ok(Parsed::Run(config)) => *config,
        Ok(Parsed::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            eprintln!("of-container-runner: {error}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("of-container-runner: failed to start runtime: {error}");
            return ExitCode::from(2);
        }
    };
    tracing::info!(runtime = %config.runtime, mode = ?config.mode, "of-container-runner starting");
    match runtime.block_on(run(config, shutdown_signal())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("of-container-runner: {error}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(extra: &[&str]) -> Vec<String> {
        let mut out: Vec<String> = [
            "of-container-runner",
            "--assignment-dir",
            "/run/openflare/standalone",
            "--render-inputs-dir",
            "/run/of/render-inputs",
            "--runtime-dir",
            "/run/openflare/containers",
            "--docker-socket",
            "/var/run/docker.sock",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        out.extend(extra.iter().map(|s| s.to_string()));
        out
    }

    #[test]
    fn installer_argv_parses() {
        let Ok(Parsed::Run(config)) = parse_args(&args(&["--runtime", "runsc"])) else {
            panic!("parse failed");
        };
        assert_eq!(config.mode, Mode::MultiTenant);
        assert_eq!(config.runtime, "runsc");
        let Ok(Parsed::Run(config)) = parse_args(&args(&[])) else {
            panic!("parse failed");
        };
        assert_eq!(config.runtime, "runsc");
    }

    #[test]
    fn gateway_map_dir_must_be_absolute() {
        let Ok(Parsed::Run(config)) =
            parse_args(&args(&["--gateway-map-dir", "/run/openflare/gateway"]))
        else {
            panic!("parse failed");
        };
        assert_eq!(
            config.gateway_map_dir,
            Some(PathBuf::from("/run/openflare/gateway"))
        );
        assert!(parse_args(&args(&["--gateway-map-dir", "gateway"])).is_err());
    }

    #[test]
    fn host_rollout_flags_parse_with_defaults_and_bounds() {
        let Ok(Parsed::Run(config)) = parse_args(&args(&[])) else {
            panic!("parse failed");
        };
        assert_eq!(config.host_rollout_concurrency, 4);
        assert_eq!(config.volume_stop_grace, Duration::from_secs(60));
        assert_eq!(config.stop_grace, Duration::from_secs(60));

        let Ok(Parsed::Run(config)) = parse_args(&args(&[
            "--host-rollout-concurrency",
            "2",
            "--volume-stop-grace-secs",
            "90",
            "--stop-grace-secs",
            "120",
        ])) else {
            panic!("parse failed");
        };
        assert_eq!(config.host_rollout_concurrency, 2);
        assert_eq!(config.volume_stop_grace, Duration::from_secs(90));
        assert_eq!(config.stop_grace, Duration::from_secs(120));
        assert!(parse_args(&args(&["--host-rollout-concurrency", "0"])).is_err());
        assert!(parse_args(&args(&["--host-rollout-concurrency", "65"])).is_err());
        assert!(parse_args(&args(&["--volume-stop-grace-secs", "0"])).is_err());
        assert!(parse_args(&args(&["--volume-stop-grace-secs", "3601"])).is_err());
        assert!(parse_args(&args(&["--stop-grace-secs", "0"])).is_err());
        assert!(parse_args(&args(&["--stop-grace-secs", "3601"])).is_err());
    }

    #[test]
    fn restore_identity_dir_is_optional_absolute_and_must_exist() {
        let Ok(Parsed::Run(config)) = parse_args(&args(&[])) else {
            panic!("parse failed");
        };
        assert_eq!(config.restore_identity_dir, None);
        assert!(parse_args(&args(&["--restore-identity-dir", "ids"])).is_err());
        assert!(parse_args(&args(&[
            "--restore-identity-dir",
            "/definitely/missing/ids"
        ]))
        .is_err());

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_string_lossy().into_owned();
        let Ok(Parsed::Run(config)) = parse_args(&args(&["--restore-identity-dir", &path])) else {
            panic!("parse failed");
        };
        assert_eq!(config.restore_identity_dir, Some(tmp.path().to_path_buf()));
    }

    #[test]
    fn runc_requires_single_owner_opt_in() {
        assert!(parse_args(&args(&["--runtime", "runc"])).is_err());
        let Ok(Parsed::Run(config)) =
            parse_args(&args(&["--runtime", "runc", "--allow-runc-single-owner"]))
        else {
            panic!("parse failed");
        };
        assert_eq!(config.mode, Mode::SingleOwner);
    }
}
