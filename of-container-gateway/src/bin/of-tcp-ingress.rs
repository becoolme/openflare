//! `of-tcp-ingress` entrypoint (containers-public-tcp-design §5).
//!
//! `of-tcp-ingress --map-dir /run/openflare/public-tcp
//!  --status-dir /run/openflare/public-tcp-status`
//!
//! Runs in the host network namespace as a non-root user with no
//! capabilities (every host port is >= 1024). The map directory and the
//! runner's sockets are mounted read-only; only the status directory is
//! writable. It never touches docker.sock or the firewall.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use of_container_gateway::public_tcp::{PUBLIC_TCP_MAP_FILE, PUBLIC_TCP_STATUS_FILE};
use of_container_gateway::tcp_ingress::{run, Config};

const USAGE: &str = "usage: of-tcp-ingress --map-dir DIR --status-dir DIR
  [--poll-interval-ms N (default 1000)]";

enum Parsed {
    Run(Config),
    Help,
}

fn parse_args(args: &[String]) -> Result<Parsed, String> {
    let mut map_dir: Option<PathBuf> = None;
    let mut status_dir: Option<PathBuf> = None;
    let mut poll_interval = Duration::from_secs(1);
    let mut iter = args.iter().skip(1);
    while let Some(flag) = iter.next() {
        let mut value = || {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match flag.as_str() {
            "-h" | "--help" => return Ok(Parsed::Help),
            "--map-dir" => map_dir = Some(value()?.into()),
            "--status-dir" => status_dir = Some(value()?.into()),
            "--poll-interval-ms" => {
                let ms = value()?
                    .parse::<u64>()
                    .ok()
                    .filter(|ms| (100..=60_000).contains(ms))
                    .ok_or("--poll-interval-ms must be 100..=60000")?;
                poll_interval = Duration::from_millis(ms);
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let map_dir = map_dir.ok_or("--map-dir is required")?;
    let status_dir = status_dir.ok_or("--status-dir is required")?;
    if !map_dir.is_absolute() || !status_dir.is_absolute() {
        return Err("--map-dir and --status-dir must be absolute".into());
    }
    Ok(Parsed::Run(Config {
        map_path: map_dir.join(PUBLIC_TCP_MAP_FILE),
        status_path: status_dir.join(PUBLIC_TCP_STATUS_FILE),
        poll_interval,
        bind_ip: None,
    }))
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
        Ok(Parsed::Run(config)) => config,
        Ok(Parsed::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            eprintln!("of-tcp-ingress: {error}\n{USAGE}");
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
            eprintln!("of-tcp-ingress: failed to start runtime: {error}");
            return ExitCode::from(2);
        }
    };
    tracing::info!(map = %config.map_path.display(), "of-tcp-ingress starting");
    runtime.block_on(run(config, shutdown_signal()));
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flags() {
        let args: Vec<String> = ["x", "--map-dir", "/run/m", "--status-dir", "/run/s"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let Ok(Parsed::Run(config)) = parse_args(&args) else {
            panic!("expected config")
        };
        assert_eq!(config.map_path, PathBuf::from("/run/m/public-tcp.json"));
        assert_eq!(
            config.status_path,
            PathBuf::from("/run/s/public-tcp-status.json")
        );
        assert!(parse_args(&["x".into(), "--map-dir".into(), "rel".into()]).is_err());
    }
}
