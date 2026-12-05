//! `vrt-container-gateway` entrypoint.
//!
//! `vrt-container-gateway --map-dir /run/openflare/gateway
//!  --ingress-dir /run/vrt/network-ingress [--upstream-dns IP[:PORT]]...`
//!
//! Runs in the host network namespace as a non-root user with only
//! `CAP_NET_BIND_SERVICE`; it never touches docker.sock or the firewall.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use vrt_container_gateway::map::MAP_FILE;
use vrt_container_gateway::server::{run, Config};

const USAGE: &str = "usage: vrt-container-gateway --map-dir DIR --ingress-dir DIR
  [--upstream-dns IP[:PORT]]... (default: nameservers from /etc/resolv.conf)
  [--poll-interval-ms N (default 1000)]";

enum Parsed {
    Run(Config),
    Help,
}

fn parse_upstream(value: &str) -> Result<SocketAddr, String> {
    if let Ok(addr) = value.parse::<SocketAddr>() {
        return Ok(addr);
    }
    value
        .parse::<IpAddr>()
        .map(|ip| SocketAddr::new(ip, 53))
        .map_err(|_| format!("invalid --upstream-dns {value}"))
}

/// `nameserver` lines of resolv.conf, skipping loopback (a host-local stub
/// resolver is fine to use from the host netns, but 127.0.0.11-style Docker
/// stubs are not reachable here).
fn resolv_conf_upstreams(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("nameserver"))
                .then(|| words.next())
                .flatten()
        })
        .filter_map(|ip| ip.parse::<IpAddr>().ok())
        .filter(|ip| !matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 127 && v4.octets()[3] == 11))
        .map(|ip| SocketAddr::new(ip, 53))
        .collect()
}

fn parse_args(args: &[String]) -> Result<Parsed, String> {
    let mut map_dir: Option<PathBuf> = None;
    let mut ingress_dir: Option<PathBuf> = None;
    let mut upstreams = Vec::new();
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
            "--ingress-dir" => ingress_dir = Some(value()?.into()),
            "--upstream-dns" => upstreams.push(parse_upstream(&value()?)?),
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
    let ingress_dir = ingress_dir.ok_or("--ingress-dir is required")?;
    if !map_dir.is_absolute() || !ingress_dir.is_absolute() {
        return Err("--map-dir and --ingress-dir must be absolute".into());
    }
    if upstreams.is_empty() {
        upstreams =
            resolv_conf_upstreams(&std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default());
    }
    Ok(Parsed::Run(Config {
        map_path: map_dir.join(MAP_FILE),
        ingress_dir,
        upstreams,
        poll_interval,
        dns_port: 53,
        http_port: 80,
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
            eprintln!("vrt-container-gateway: {error}\n{USAGE}");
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
            eprintln!("vrt-container-gateway: failed to start runtime: {error}");
            return ExitCode::from(2);
        }
    };
    tracing::info!(
        map = %config.map_path.display(),
        upstreams = config.upstreams.len(),
        "vrt-container-gateway starting"
    );
    runtime.block_on(run(config, shutdown_signal()));
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(extra: &[&str]) -> Vec<String> {
        [
            "vrt-container-gateway",
            "--map-dir",
            "/run/gw",
            "--ingress-dir",
            "/run/in",
        ]
        .iter()
        .chain(extra)
        .map(|s| s.to_string())
        .collect()
    }

    #[test]
    fn parses_flags() {
        let Ok(Parsed::Run(config)) = parse_args(&args(&[
            "--upstream-dns",
            "1.1.1.1",
            "--upstream-dns",
            "9.9.9.9:5353",
        ])) else {
            panic!("expected config")
        };
        assert_eq!(config.map_path, PathBuf::from("/run/gw/map.json"));
        assert_eq!(
            config.upstreams,
            vec![
                "1.1.1.1:53".parse().unwrap(),
                "9.9.9.9:5353".parse().unwrap()
            ]
        );
        assert!(parse_args(&args(&["--upstream-dns", "nope"])).is_err());
        assert!(parse_args(&["x".into(), "--map-dir".into(), "rel".into()]).is_err());
    }

    #[test]
    fn resolv_conf_skips_docker_stub() {
        let text =
            "# c\nnameserver 127.0.0.11\nnameserver 10.0.0.2\nsearch x\nnameserver 127.0.0.53\n";
        assert_eq!(
            resolv_conf_upstreams(text),
            vec![
                "10.0.0.2:53".parse().unwrap(),
                "127.0.0.53:53".parse().unwrap()
            ]
        );
    }
}
