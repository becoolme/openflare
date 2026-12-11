//! `of-container-agent-supervisor` command-line entrypoint.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use of_container_agent::supervisor::{run_supervisor, IsolationConfig, SupervisorConfig};
use of_container_agent::LeaseStoreArgs;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let config = match parse_args(&args) {
        Ok(ParseOutcome::Run(config)) => config,
        Ok(ParseOutcome::Help) => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            eprintln!("of-container-agent-supervisor: {error}");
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
            eprintln!("of-container-agent-supervisor: failed to start runtime: {error}");
            return ExitCode::from(2);
        }
    };

    match runtime.block_on(run_supervisor(*config, shutdown_signal())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("of-container-agent-supervisor: {error}");
            ExitCode::from(1)
        }
    }
}

enum ParseOutcome {
    Run(Box<SupervisorConfig>),
    Help,
}

fn parse_args(args: &[String]) -> Result<ParseOutcome, String> {
    let mut tenant_config_dir: Option<PathBuf> = None;
    let mut socket_dir: Option<PathBuf> = None;
    let mut control_socket_dir: Option<PathBuf> = None;
    let mut secret_dir: Option<PathBuf> = None;
    let mut registry_credential_dir: Option<PathBuf> = None;
    let mut upstream: Option<PathBuf> = None;
    let mut isolation_uid_base: Option<u32> = None;
    let mut isolation_uid_span: Option<u32> = None;
    let mut isolation_uid_registry: Option<PathBuf> = None;
    let mut scan_interval_ms = 1_000u64;
    let mut max_tenants = 512usize;
    let mut max_connections_per_tenant = 256usize;
    let mut connect_timeout_ms = 2_000u64;
    let mut shutdown_timeout_ms = 5_000u64;
    let mut policy_runtime = "runsc".to_string();
    let mut allow_runc_dev = false;
    let mut platform_digests = BTreeSet::new();
    let mut policy_nano_cpus = 1_000_000_000u64;
    let mut policy_memory_bytes = 256u64 * 1024 * 1024;
    let mut reaper_inactivity_timeout_ms = 300_000u64;
    let mut reaper_sweep_interval_ms = 5_000u64;
    let mut reaper_stop_grace_seconds = 10u64;
    let mut image_pull_timeout_ms = 600_000u64;
    let mut max_concurrent_image_pulls = 2usize;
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
            "--tenant-config-dir" => tenant_config_dir = Some(PathBuf::from(value(flag)?)),
            "--socket-dir" => socket_dir = Some(PathBuf::from(value(flag)?)),
            "--control-socket-dir" => control_socket_dir = Some(PathBuf::from(value(flag)?)),
            "--secret-dir" => secret_dir = Some(PathBuf::from(value(flag)?)),
            "--registry-credential-dir" => {
                registry_credential_dir = Some(PathBuf::from(value(flag)?));
            }
            "--upstream" => upstream = Some(PathBuf::from(value(flag)?)),
            "--isolation-uid-base" => {
                isolation_uid_base = Some(
                    value(flag)?
                        .parse()
                        .map_err(|_| "--isolation-uid-base must be a uid".to_string())?,
                );
            }
            "--isolation-uid-span" => {
                isolation_uid_span =
                    Some(value(flag)?.parse().map_err(|_| {
                        "--isolation-uid-span must be a positive integer".to_string()
                    })?);
            }
            "--isolation-uid-registry" => {
                isolation_uid_registry = Some(PathBuf::from(value(flag)?));
            }
            "--scan-interval-ms" => {
                scan_interval_ms = value(flag)?
                    .parse()
                    .map_err(|_| "--scan-interval-ms must be a positive integer".to_string())?;
            }
            "--max-tenants" => {
                max_tenants = value(flag)?
                    .parse()
                    .map_err(|_| "--max-tenants must be a positive integer".to_string())?;
            }
            "--max-connections-per-tenant" => {
                max_connections_per_tenant = value(flag)?.parse().map_err(|_| {
                    "--max-connections-per-tenant must be a positive integer".to_string()
                })?;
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
            "--policy-runtime" => policy_runtime = value(flag)?,
            "--allow-runc-dev" => allow_runc_dev = true,
            "--platform-allowed-digest" => {
                platform_digests.insert(value(flag)?);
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
            "--image-pull-timeout-ms" => {
                image_pull_timeout_ms = value(flag)?.parse().map_err(|_| {
                    "--image-pull-timeout-ms must be a positive integer".to_string()
                })?;
            }
            "--max-concurrent-image-pulls" => {
                max_concurrent_image_pulls = value(flag)?.parse().map_err(|_| {
                    "--max-concurrent-image-pulls must be a positive integer".to_string()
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

    let lease_watch = lease_store_args.build_config(
        lease_holder_id,
        lease_holder_id_file,
        lease_clock_skew_margin_ms,
    )?;

    let isolation = match (
        isolation_uid_base,
        isolation_uid_span,
        isolation_uid_registry,
    ) {
        (Some(base), Some(span), Some(uid_registry)) => Some(IsolationConfig {
            base,
            span,
            uid_registry,
        }),
        (None, None, None) => None,
        _ => {
            return Err(
                "--isolation-uid-base, --isolation-uid-span and --isolation-uid-registry must be provided together"
                    .to_string(),
            );
        }
    };

    let config = SupervisorConfig {
        tenant_config_dir: tenant_config_dir
            .ok_or_else(|| "--tenant-config-dir is required".to_string())?,
        socket_dir: socket_dir.ok_or_else(|| "--socket-dir is required".to_string())?,
        control_socket_dir: control_socket_dir
            .ok_or_else(|| "--control-socket-dir is required".to_string())?,
        secret_dir: secret_dir.ok_or_else(|| "--secret-dir is required".to_string())?,
        registry_credential_dir,
        upstream_path: upstream.ok_or_else(|| "--upstream is required".to_string())?,
        isolation,
        scan_interval: Duration::from_millis(scan_interval_ms),
        max_tenants,
        max_connections_per_tenant,
        upstream_connect_timeout: Duration::from_millis(connect_timeout_ms),
        shutdown_timeout: Duration::from_millis(shutdown_timeout_ms),
        policy_runtime,
        allow_runc_dev,
        platform_image_digests: platform_digests,
        policy_nano_cpus,
        policy_memory_bytes,
        reaper_inactivity_timeout: Duration::from_millis(reaper_inactivity_timeout_ms),
        reaper_sweep_interval: Duration::from_millis(reaper_sweep_interval_ms),
        reaper_stop_grace_seconds,
        lease_watch,
        provision_tenant_networks: true,
        enforce_tenant_network_isolation: true,
        prepare_images: true,
        image_pull_timeout: Duration::from_millis(image_pull_timeout_ms),
        max_concurrent_image_pulls,
    };
    config.validate()?;
    Ok(ParseOutcome::Run(Box::new(config)))
}

async fn shutdown_signal() {
    let mut terminate =
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(signal) => signal,
            Err(error) => {
                tracing::error!(error = %error, "failed to install SIGTERM handler");
                return;
            }
        };
    tokio::select! {
        result = tokio::signal::ctrl_c() => {
            if let Err(error) = result {
                tracing::error!(error = %error, "failed while waiting for SIGINT");
            }
        }
        _ = terminate.recv() => {}
    }
}

fn print_usage() {
    eprintln!(
        "usage: of-container-agent-supervisor --tenant-config-dir <dir> --socket-dir <dir> --control-socket-dir <dir> --secret-dir <dir> --upstream <docker.sock>\n\
         options:\n\
           --scan-interval-ms <n>                descriptor poll interval (default 1000)\n\
           --max-tenants <n>                     maximum provisioned tenants (default 512)\n\
           --max-connections-per-tenant <n>      per-tenant proxy connections (default 256)\n\
           --connect-timeout-ms <n>              upstream unix connect timeout (default 2000)\n\
           --shutdown-timeout-ms <n>             tenant shutdown grace (default 5000)\n\
           --policy-runtime <name>               forced Docker runtime (default runsc)\n\
           --allow-runc-dev                    explicit local-development acknowledgement for runc\n\
           --platform-allowed-digest <d>         platform/sidecar sha256 digest; repeatable\n\
           --policy-nano-cpus <n>                CPU clamp, NanoCpus units (default 1000000000)\n\
           --policy-memory-bytes <n>             memory clamp in bytes (default 268435456)\n\
           --reaper-inactivity-timeout-ms <n>    container inactivity timeout (default 300000)\n\
           --reaper-sweep-interval-ms <n>        reaper sweep interval (default 5000)\n\
           --reaper-stop-grace-seconds <n>       Docker stop SIGTERM grace (default 10)\n\
           --registry-credential-dir <path>      optional image pull credential directory\n\
           --isolation-uid-base <uid>            per-tenant uid range start (with span + registry)\n\
           --isolation-uid-span <n>              per-tenant uid range size\n\
           --isolation-uid-registry <path>       of-host's tenant uid registry file (read only)\n\
           --image-pull-timeout-ms <n>           per-image pull timeout (default 600000)\n\
           --max-concurrent-image-pulls <n>      node-wide pull concurrency (default 2)\n\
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
