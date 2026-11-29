//! `vrt-container-agent` command-line entrypoint.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use vrt_container_agent::{run, AgentConfig, PolicyConfig};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let config = match parse_args(&args) {
        Ok(ParseOutcome::Run(config)) => config,
        Ok(ParseOutcome::Help) => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            eprintln!("vrt-container-agent: {error}");
            print_usage();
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
            eprintln!("vrt-container-agent: failed to start runtime: {error}");
            return ExitCode::from(2);
        }
    };

    match runtime.block_on(run(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("vrt-container-agent: {error}");
            ExitCode::from(1)
        }
    }
}

enum ParseOutcome {
    Run(AgentConfig),
    Help,
}

fn parse_args(args: &[String]) -> Result<ParseOutcome, String> {
    let mut listen: Option<PathBuf> = None;
    let mut upstream: Option<PathBuf> = None;
    let mut max_connections = 256usize;
    let mut connect_timeout_ms = 2_000u64;
    let mut shutdown_timeout_ms = 5_000u64;
    let mut enforce_policy = false;
    let mut policy_runtime = "runsc".to_string();
    let mut policy_digests = BTreeSet::new();
    let mut policy_nano_cpus = 1_000_000_000u64;
    let mut policy_memory_bytes = 256u64 * 1024 * 1024;

    let mut i = 1;
    while i < args.len() {
        let flag = args[i].as_str();
        let mut value = |name: &str| -> Result<String, String> {
            i += 1;
            args.get(i)
                .cloned()
                .ok_or_else(|| format!("{name} requires a value"))
        };
        match flag {
            "--help" | "-h" => return Ok(ParseOutcome::Help),
            "--listen" => listen = Some(PathBuf::from(value(flag)?)),
            "--upstream" => upstream = Some(PathBuf::from(value(flag)?)),
            "--max-connections" => {
                max_connections = value(flag)?
                    .parse()
                    .map_err(|_| "--max-connections must be a positive integer".to_string())?;
            }
            "--connect-timeout-ms" => {
                connect_timeout_ms = value(flag)?
                    .parse()
                    .map_err(|_| "--connect-timeout-ms must be a positive integer".to_string())?;
            }
            "--shutdown-timeout-ms" => {
                shutdown_timeout_ms = value(flag)?
                    .parse()
                    .map_err(|_| "--shutdown-timeout-ms must be a positive integer".to_string())?;
            }
            "--enforce-policy" => enforce_policy = true,
            "--policy-runtime" => policy_runtime = value(flag)?,
            "--policy-allowed-digest" => {
                policy_digests.insert(value(flag)?);
            }
            "--policy-nano-cpus" => {
                policy_nano_cpus = value(flag)?
                    .parse()
                    .map_err(|_| "--policy-nano-cpus must be a positive integer".to_string())?;
            }
            "--policy-memory-bytes" => {
                policy_memory_bytes = value(flag)?
                    .parse()
                    .map_err(|_| "--policy-memory-bytes must be a positive integer".to_string())?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }

    let listen = listen.ok_or_else(|| "--listen is required".to_string())?;
    let upstream = upstream.ok_or_else(|| "--upstream is required".to_string())?;
    let mut config = AgentConfig::new(listen, upstream);
    config.max_connections = max_connections;
    config.upstream_connect_timeout = Duration::from_millis(connect_timeout_ms);
    config.shutdown_timeout = Duration::from_millis(shutdown_timeout_ms);
    if enforce_policy {
        config.policy = Some(PolicyConfig::new(
            policy_runtime,
            policy_digests,
            policy_nano_cpus,
            policy_memory_bytes,
        ));
    }
    config.validate().map_err(|error| error.to_string())?;
    Ok(ParseOutcome::Run(config))
}

fn print_usage() {
    eprintln!(
        "usage: vrt-container-agent --listen <workerd-facing.sock> --upstream <docker.sock>\n\
         options:\n\
           --max-connections <n>       maximum concurrent proxied connections (default 256)\n\
           --connect-timeout-ms <n>    upstream unix connect timeout (default 2000)\n\
           --shutdown-timeout-ms <n>   active stream shutdown grace (default 5000)
\
           --enforce-policy             enable M1.3 container-create policy enforcement
\
           --policy-runtime <name>      forced Docker runtime (default runsc)
\
           --policy-allowed-digest <d>  allowed sha256:<64 hex> digest; repeatable, required with policy
\
           --policy-nano-cpus <n>       CPU clamp, NanoCpus units (default 1000000000)
\
           --policy-memory-bytes <n>    memory clamp in bytes (default 268435456)"
    );
}
