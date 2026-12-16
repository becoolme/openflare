//! `of-container-agent` command-line entrypoint.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use of_container_agent::{
    run, AgentConfig, ControlAuthConfig, LeaseStoreArgs, PolicyConfig, ReaperConfig,
    ReaperControlConfig,
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let config = match parse_args(&args) {
        Ok(ParseOutcome::Run(config)) => config,
        Ok(ParseOutcome::Help) => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            eprintln!("of-container-agent: {error}");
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
            eprintln!("of-container-agent: failed to start runtime: {error}");
            return ExitCode::from(2);
        }
    };

    match runtime.block_on(run(*config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("of-container-agent: {error}");
            ExitCode::from(1)
        }
    }
}

enum ParseOutcome {
    Run(Box<AgentConfig>),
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
    let mut allow_runc_dev = false;
    let mut policy_digests = BTreeSet::new();
    let mut policy_sidecar_digests = BTreeSet::new();
    let mut policy_nano_cpus = 1_000_000_000u64;
    let mut policy_memory_bytes = 256u64 * 1024 * 1024;
    let mut reaper_session_id: Option<String> = None;
    let mut policy_session_id: Option<String> = None;
    let mut reaper_control_socket: Option<PathBuf> = None;
    let mut control_tenant_id: Option<String> = None;
    let mut control_auth_secret_file: Option<PathBuf> = None;
    let mut reaper_inactivity_timeout_ms = 300_000u64;
    let mut reaper_sweep_interval_ms = 5_000u64;
    let mut reaper_stop_grace_seconds = 10u64;
    let mut lease_store_args = LeaseStoreArgs::new();
    let mut lease_holder_id: Option<String> = None;
    let mut lease_holder_id_file: Option<PathBuf> = None;
    let mut lease_clock_skew_margin_ms = 5_000u64;

    let mut i = 1;
    while i < args.len() {
        let flag = args[i].as_str();
        let mut value = |name: &str| -> Result<String, String> {
            i += 1;
            args.get(i)
                .cloned()
                .ok_or_else(|| format!("{name} requires a value"))
        };
        if lease_store_args.consume(flag, &mut value)? {
            i += 1;
            continue;
        }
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
            "--allow-runc-dev" => allow_runc_dev = true,
            "--policy-allowed-digest" => {
                policy_digests.insert(value(flag)?);
            }
            "--policy-sidecar-digest" => {
                policy_sidecar_digests.insert(value(flag)?);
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
            "--reaper-session-id" => reaper_session_id = Some(value(flag)?),
            "--policy-session-id" => policy_session_id = Some(value(flag)?),
            "--reaper-control-socket" => {
                reaper_control_socket = Some(PathBuf::from(value(flag)?));
            }
            "--control-tenant-id" => control_tenant_id = Some(value(flag)?),
            "--control-auth-secret-file" => {
                control_auth_secret_file = Some(PathBuf::from(value(flag)?));
            }
            "--reaper-inactivity-timeout-ms" => {
                reaper_inactivity_timeout_ms = value(flag)?.parse().map_err(|_| {
                    "--reaper-inactivity-timeout-ms must be a positive integer".to_string()
                })?;
            }
            "--reaper-sweep-interval-ms" => {
                reaper_sweep_interval_ms = value(flag)?.parse().map_err(|_| {
                    "--reaper-sweep-interval-ms must be a positive integer".to_string()
                })?;
            }
            "--reaper-stop-grace-seconds" => {
                reaper_stop_grace_seconds = value(flag)?.parse().map_err(|_| {
                    "--reaper-stop-grace-seconds must be a positive integer".to_string()
                })?;
            }
            "--lease-holder-id" => lease_holder_id = Some(value(flag)?),
            "--lease-holder-id-file" => {
                lease_holder_id_file = Some(PathBuf::from(value(flag)?));
            }
            "--lease-clock-skew-margin-ms" => {
                lease_clock_skew_margin_ms = value(flag)?.parse().map_err(|_| {
                    "--lease-clock-skew-margin-ms must be a positive integer".to_string()
                })?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }

    if policy_runtime != "runsc" && !(policy_runtime == "runc" && allow_runc_dev) {
        return Err("policy runtime must be runsc; runc requires --allow-runc-dev".to_string());
    }
    let listen = listen.ok_or_else(|| "--listen is required".to_string())?;
    let upstream = upstream.ok_or_else(|| "--upstream is required".to_string())?;
    let mut config = AgentConfig::new(listen, upstream);
    config.max_connections = max_connections;
    config.upstream_connect_timeout = Duration::from_millis(connect_timeout_ms);
    config.shutdown_timeout = Duration::from_millis(shutdown_timeout_ms);
    if enforce_policy {
        let mut policy = PolicyConfig::new(
            policy_runtime,
            policy_digests,
            policy_nano_cpus,
            policy_memory_bytes,
        )
        .with_platform_sidecar_digests(policy_sidecar_digests);
        // Per-container Docker calls are only forwarded for containers of
        // this workerd session; without one every container call is refused.
        if let Some(session_id) = policy_session_id.or_else(|| reaper_session_id.clone()) {
            if !of_config::valid_session_id(&session_id) {
                return Err("--policy-session-id must be a valid workerd session id".to_string());
            }
            policy = policy.with_container_instance_quotas(Default::default(), session_id);
        }
        config.policy = Some(policy);
    } else if policy_session_id.is_some() {
        return Err("--policy-session-id requires --enforce-policy".to_string());
    }
    let control = match (
        reaper_control_socket,
        control_tenant_id,
        control_auth_secret_file,
    ) {
        (Some(listen_path), Some(tenant_id), Some(secret_path)) => {
            let secret = of_securefs::load_service_secret(
                &secret_path,
                of_securefs::SecretPurpose::ServiceHmac,
            )
            .map_err(|error| format!("control auth secret file: {error}"))?;
            Some(ReaperControlConfig {
                listen_path,
                inactivity_timeout: Duration::from_millis(reaper_inactivity_timeout_ms),
                max_body_bytes: 4096,
                auth: ControlAuthConfig { tenant_id, secret },
            })
        }
        (None, None, None) => None,
        _ => {
            return Err(
                "--reaper-control-socket, --control-tenant-id and --control-auth-secret-file must be provided together"
                    .to_string(),
            );
        }
    };
    let lease_watch = lease_store_args.build_config(
        lease_holder_id,
        lease_holder_id_file,
        lease_clock_skew_margin_ms,
    )?;
    if control.is_some() || lease_watch.is_some() {
        let Some(session_id) = reaper_session_id else {
            return Err(
                "--reaper-session-id is required for activity or lease reclamation".to_string(),
            );
        };
        config.reaper = Some(ReaperConfig {
            control,
            session_id,
            sweep_interval: Duration::from_millis(reaper_sweep_interval_ms),
            stop_grace_seconds: reaper_stop_grace_seconds,
            lease_watch,
        });
    } else if reaper_session_id.is_some() {
        return Err("--reaper-session-id requires activity control or lease watching".to_string());
    }
    config.validate().map_err(|error| error.to_string())?;
    Ok(ParseOutcome::Run(Box::new(config)))
}

fn print_usage() {
    eprintln!(
        "usage: of-container-agent --listen <workerd-facing.sock> --upstream <docker.sock>\n\
         options:\n\
           --max-connections <n>                 maximum concurrent proxied connections (default 256)\n\
           --connect-timeout-ms <n>              upstream unix connect timeout (default 2000)\n\
           --shutdown-timeout-ms <n>             active stream shutdown grace (default 5000)\n\
           --enforce-policy                      enable M1.3 container-create policy enforcement\n\
           --policy-runtime <name>               forced Docker runtime (default runsc)\n\
           --allow-runc-dev                    explicit local-development acknowledgement for runc\n\
           --policy-allowed-digest <d>           allowed sha256:<64 hex> digest; repeatable, required with policy\n\
           --policy-nano-cpus <n>                CPU clamp, NanoCpus units (default 1000000000)\n\
           --policy-memory-bytes <n>             memory clamp in bytes (default 268435456)\n\
           --policy-session-id <id>              workerd session whose containers the policy proxy may address\n\
           --reaper-session-id <id>              enable M1.4 reaper for an exact workerd session id\n\
           --reaper-control-socket <path>        shim activity control socket; required with reaper\n\
           --reaper-inactivity-timeout-ms <n>    container inactivity timeout (default 300000)\n\
           --reaper-sweep-interval-ms <n>        reaper sweep interval (default 5000)\n\
           --reaper-stop-grace-seconds <n>       Docker stop SIGTERM grace (default 10)\n\
           --lease-store-fs-root <path>          placement object-store fs root; requires holder id\n\
           --lease-store-s3-endpoint <url>       placement S3 endpoint; requires region/bucket/key files\n\
           --lease-store-s3-region <region>      placement S3 signing region\n\
           --lease-store-s3-bucket <bucket>      placement S3 bucket\n\
           --lease-store-s3-access-key-file <p>  owner-only 0600 access-key file\n\
           --lease-store-s3-secret-key-file <p>  owner-only 0600 secret-key file\n\
           --lease-store-s3-timeout-ms <n>       placement S3 request timeout (default 5000)\n\
           --lease-store-s3-retries <n>          placement S3 idempotent retries (default 2)\n\
           --lease-store-s3-prefix <prefix>      optional object key prefix\n\
           --lease-holder-id <id>                this host placement holder identity\n\
           --lease-clock-skew-margin-ms <n>      placement clock-skew margin (default 5000)"
    );
}
