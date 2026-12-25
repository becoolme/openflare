//! `of-sql serve` -- D1 data-plane SQL service.
//!
//! Auth: only the provider may call (shared 0600 secret signed token).
//! Listens on a unix socket or TCP, exactly one of them; /healthz needs no auth;
//! SIGTERM -> stop accepting -> drain in-flight transactions -> exit.

use of_securefs::SecretPurpose;
use of_sql::service::{load_secret_0600, ServiceAuth, ServiceConfig};
use of_sql::wire::AppState;
use std::path::PathBuf;
use std::process::ExitCode;
use tokio::signal::unix::{signal, SignalKind};

fn main() -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(_) => {
            eprintln!("of-sql: failed to build runtime");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(run())
}

fn usage() -> ExitCode {
    eprintln!("usage: of-sql serve --config <path>");
    eprintln!("       of-sql follower --config <path>");
    eprintln!("       of-sql promote --config <follower.toml> [--writer-db-root <dir>] [--json]");
    eprintln!("       of-sql promote --check --config <follower.toml>");
    eprintln!(
        "       of-sql takeover --config <writer.toml> --database <id> --expect-epoch <n> [--json]"
    );
    eprintln!("       of-sql time-travel --config <path> --db <id> (--at <unix-ms> | --bookmark <bm>) [--dry-run] [--json]");
    ExitCode::FAILURE
}

async fn run() -> ExitCode {
    tracing_subscriber::fmt()
        .json()
        // Keep stdout machine-readable for `time-travel --json`.
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "of_sql=info".into()),
        )
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("time-travel") {
        return run_time_travel(&args[1..]).await;
    }
    if args.first().map(String::as_str) == Some("takeover") {
        return run_takeover(&args[1..]).await;
    }
    if args.first().map(String::as_str) == Some("promote") {
        let path = args
            .windows(2)
            .find(|w| w[0] == "--config")
            .map(|w| PathBuf::from(&w[1]))
            .or_else(|| std::env::var_os("OF_SQL_FOLLOWER_CONFIG").map(PathBuf::from));
        let Some(path) = path else {
            eprintln!("of-sql promote: --config or OF_SQL_FOLLOWER_CONFIG is required");
            return ExitCode::FAILURE;
        };
        if args.iter().any(|a| a == "--check") {
            return run_promote_check(path).await;
        }
        let writer_db_root = args
            .windows(2)
            .find(|w| w[0] == "--writer-db-root")
            .map(|w| PathBuf::from(&w[1]));
        let json_out = args.iter().any(|a| a == "--json");
        return run_promote(path, writer_db_root, json_out).await;
    }
    if args.first().map(String::as_str) == Some("follower") {
        let path = match args.as_slice() {
            [_, flag, path] if flag == "--config" => Some(PathBuf::from(path)),
            [_, path] if !path.starts_with('-') => Some(PathBuf::from(path)),
            _ => std::env::var_os("OF_SQL_FOLLOWER_CONFIG").map(PathBuf::from),
        };
        return match path {
            Some(path) => run_follower(path).await,
            None => usage(),
        };
    }
    let config_path = std::env::var_os("OF_SQL_CONFIG")
        .map(PathBuf::from)
        .or_else(|| match args.as_slice() {
            [cmd, flag, path] if cmd == "serve" && flag == "--config" => Some(PathBuf::from(path)),
            [flag, path] if flag == "--config" => Some(PathBuf::from(path)),
            [path] if !path.starts_with('-') => Some(PathBuf::from(path)),
            _ => None,
        });
    let Some(config_path) = config_path else {
        return usage();
    };
    let raw = match std::fs::read(&config_path) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "failed to read config");
            return ExitCode::FAILURE;
        }
    };
    let config: ServiceConfig = match serde_json::from_slice(&raw)
        .or_else(|_| toml::from_str::<ServiceConfig>(std::str::from_utf8(&raw).unwrap_or("")))
    {
        Ok(c) => c,
        Err(_) => {
            tracing::error!("config parse failed (JSON or TOML expected)");
            return ExitCode::FAILURE;
        }
    };
    if let Err(field) = config.validate() {
        tracing::error!(field, "invalid config");
        return ExitCode::FAILURE;
    }
    // Secret file validation (0600) -- missing/insecure fails closed immediately;
    // contents never enter logs.
    let bookmark_key =
        match load_secret_0600(&config.bookmark_secret_file, SecretPurpose::ServiceHmac) {
            Ok(k) => k,
            Err(e) => {
                tracing::error!(error = %e, path = %config.bookmark_secret_file.display(),
                "bookmark secret file unusable");
                return ExitCode::FAILURE;
            }
        };
    let auth_secret = match load_secret_0600(&config.auth_secret_file, SecretPurpose::ServiceHmac) {
        Ok(k) => k,
        Err(e) => {
            tracing::error!(error = %e, path = %config.auth_secret_file.display(),
                "auth secret file unusable");
            return ExitCode::FAILURE;
        }
    };
    let mut key = [0u8; 32];
    key.copy_from_slice(&bookmark_key[..32]);
    drop(bookmark_key);
    let transfer_spool = config
        .transfer_spool_dir
        .clone()
        .unwrap_or_else(|| of_sql::paths::transfer_spool_root_for(&config.db_root));
    let mut state = AppState::new(config.db_root.clone(), key)
        .with_auth(ServiceAuth::new(auth_secret))
        .with_permits(config.global_concurrency)
        .with_body_max(config.body_max_bytes)
        .with_body_read_timeout(std::time::Duration::from_millis(
            config.body_read_timeout_ms,
        ))
        .with_transfer(
            std::time::Duration::from_millis(config.transfer_deadline_ms),
            config.transfer_max_bytes,
            transfer_spool.clone(),
        );
    // Transfer jobs are memory-only: every spool file from a previous run is
    // orphaned, so the tree is swept before serving.
    of_sql::wire::sweep_transfer_spool(&transfer_spool);
    state.txn_budget = std::time::Duration::from_millis(config.operation_timeout_ms);
    // T36: object-store persistence (section 4, fail closed -- config is already blocked in validate;
    // none is test/dev only, with a startup WARN).
    match build_persister(&config) {
        Ok(Some(pair)) => {
            let registry = (*state.registry).clone().with_persisters(pair);
            state.registry = std::sync::Arc::new(registry);
        }
        Ok(None) => {
            tracing::warn!(
                "persistence backend = none: local fsync only, NO replication; test/dev only"
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "persistence init failed (fail closed)");
            return ExitCode::FAILURE;
        }
    }
    let state = std::sync::Arc::new(state);
    let _http_dlq_sweeper = of_sql::queue::spawn_http_dlq_sweeper(state.registry.clone());

    // Issue #625: K2 records are only deleted when `reap` is called, and no
    // scheduler did. Reap the registered streams on a fixed cadence, bounded
    // per round and under the normal K2 write budget, so one tenant's expired
    // records cannot grow the shared volume forever. The round covers open
    // and persisted streams alike, so a restart cannot strand records in
    // streams nobody reopens.
    let _k2_reaper = of_sql::k2::spawn_k2_reaper(state.registry.clone());

    // RV-R53.3: periodic bounded tombstone GC — every GC_SWEEP_INTERVAL
    // reclaims object-store data for `.dropped` markers past retention.
    // Runs on spawn_blocking (sync store IO), failures isolated per
    // database, and absent persistence the round is a no-op.
    {
        let reg = state.registry.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(of_sql::engine::GC_SWEEP_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let r = reg.clone();
                let report = tokio::task::spawn_blocking(move || r.gc_tombstoned_round()).await;
                match report {
                    Ok(rep) if rep.failures > 0 => tracing::warn!(
                        scanned = rep.scanned,
                        reclaimed = rep.reclaimed,
                        failures = rep.failures,
                        "tombstone gc round finished with isolated failures"
                    ),
                    Ok(rep) if rep.reclaimed > 0 => tracing::info!(
                        scanned = rep.scanned,
                        reclaimed = rep.reclaimed,
                        objects_freed = rep.objects_freed,
                        "tombstone gc round reclaimed databases"
                    ),
                    Ok(_) => {}
                    Err(e) => tracing::warn!(%e, "tombstone gc round panicked/join failed"),
                }
            }
        });
    }

    // Issue #394: checkpoints queue superseded segments/snapshots for a bounded
    // background GC sweep. Draining here (off the writer lock) keeps object-store
    // usage proportional to database size instead of process uptime.
    {
        let reg = state.registry.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(of_sql::engine::ORPHAN_GC_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let r = reg.clone();
                let report = tokio::task::spawn_blocking(move || r.gc_orphans_round()).await;
                match report {
                    Ok(rep) if rep.failed > 0 => tracing::warn!(
                        databases = rep.databases,
                        deleted = rep.deleted,
                        failed = rep.failed,
                        requeued = rep.requeued,
                        "orphan gc round finished with isolated failures"
                    ),
                    Ok(rep) if rep.deleted > 0 => tracing::info!(
                        databases = rep.databases,
                        deleted = rep.deleted,
                        requeued = rep.requeued,
                        "orphan gc round reclaimed superseded objects"
                    ),
                    Ok(_) => {}
                    Err(e) => tracing::warn!(%e, "orphan gc round panicked/join failed"),
                }
            }
        });
    }

    // metrics internal listener.
    if let Some(addr) = &config.metrics_listen {
        let addr: std::net::SocketAddr = addr.parse().expect("validated");
        match tokio::net::TcpListener::bind(addr).await {
            Ok(l) => {
                let router = of_sql::metrics::router();
                tokio::spawn(async move {
                    let _ = axum::serve(l, router).await;
                });
                tracing::info!(%addr, "metrics listener bound");
            }
            Err(e) => {
                tracing::error!(error = %e, %addr, "metrics listen failed");
                return ExitCode::FAILURE;
            }
        }
    }

    let takeover_auth = state.auth.clone().expect("service auth configured");
    let app = of_sql::wire::app((*state).clone()).merge(of_sql::takeover_http::router(
        (*state).clone(),
        takeover_auth,
        config.db_root.clone(),
        of_sql::service::persistence_store_fingerprint(&config.persistence),
    ));
    let drain = std::time::Duration::from_millis(config.drain_timeout_ms);
    let mut sigterm = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(_) => {
            tracing::error!("failed to install SIGTERM handler");
            return ExitCode::FAILURE;
        }
    };

    if let Some(dir) = &config.unix_dir {
        // UDS: 0700 dir + 0600 socket (same convention as of-provider unixsock).
        if let Err(e) = of_securefs::ensure_secure_dir(dir) {
            tracing::error!(error = %e, "unixDir unusable");
            return ExitCode::FAILURE;
        }
        let path = dir.join("of-sql.sock");
        // F1: 0600 from birth — staged bind + rename (dir is 0700, so
        // the old bind-then-chmod window was already sealed).
        let _ = std::fs::remove_file(&path); // stale socket
        let std_listener = match of_securefs::bind_unix_private(&path, 0o600) {
            Ok(l) => l,
            Err(e) => {
                tracing::error!(error = %e, "unix bind failed");
                return ExitCode::FAILURE;
            }
        };
        std_listener.set_nonblocking(true).ok();
        let listener = match tokio::net::UnixListener::from_std(std_listener) {
            Ok(l) => l,
            Err(e) => {
                tracing::error!(error = %e, "unix listener conversion failed");
                return ExitCode::FAILURE;
            }
        };
        tracing::info!(path = %path.display(), "of-sql listening (unix)");
        let state2 = state.clone();
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                sigterm.recv().await;
                shutdown_sequence(&state2, drain).await;
            })
            .await;
        return ExitCode::SUCCESS;
    }

    let addr: std::net::SocketAddr = config
        .listen_tcp
        .as_ref()
        .expect("validated")
        .parse()
        .expect("validated");
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, %addr, "tcp bind failed");
            return ExitCode::FAILURE;
        }
    };
    tracing::info!(%addr, "of-sql listening (tcp)");
    let state2 = state.clone();
    let _ = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            sigterm.recv().await;
            shutdown_sequence(&state2, drain).await;
        })
        .await;
    ExitCode::SUCCESS
}

fn arg_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

/// `of-sql time-travel`: offline restore to a time or bookmark.
async fn run_time_travel(args: &[String]) -> ExitCode {
    use of_sql::paths::ResourceKind;
    use of_sql::time_travel::{restore, TimeTravelConfig};
    use std::sync::Arc;

    let config_path = arg_value(args, "--config")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("OF_SQL_TIME_TRAVEL_CONFIG").map(PathBuf::from));
    let Some(config_path) = config_path else {
        eprintln!("usage: of-sql time-travel --config <path> --db <id> (--at <unix-ms> | --bookmark <bm>) [--dry-run] [--json]");
        return ExitCode::FAILURE;
    };
    let Some(database_id) = arg_value(args, "--db") else {
        eprintln!("time-travel: --db <id> is required");
        return ExitCode::FAILURE;
    };
    let at = arg_value(args, "--at");
    let bookmark = arg_value(args, "--bookmark");
    let at_ms = match at {
        Some(s) => match s.parse::<u64>() {
            Ok(v) => Some(v),
            Err(_) => {
                eprintln!("time-travel: --at must be unix milliseconds");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
    if at_ms.is_some() == bookmark.is_some() {
        eprintln!("time-travel: exactly one of --at or --bookmark is required");
        return ExitCode::FAILURE;
    }
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let json_out = args.iter().any(|a| a == "--json");

    let raw = match std::fs::read(&config_path) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, path = %config_path.display(),
                "failed to read time-travel config");
            return ExitCode::FAILURE;
        }
    };
    let config: TimeTravelConfig = match serde_json::from_slice(&raw)
        .or_else(|_| toml::from_str::<TimeTravelConfig>(std::str::from_utf8(&raw).unwrap_or("")))
    {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "time-travel config parse failed (JSON or TOML expected)");
            return ExitCode::FAILURE;
        }
    };
    if let Err(field) = config.validate() {
        tracing::error!(field, "invalid time-travel config");
        return ExitCode::FAILURE;
    }
    let store = match of_sql::service::open_object_store(&config.persistence) {
        Ok(Some(s)) => s,
        Ok(None) => {
            tracing::error!("time travel requires persistence.backend fs|s3");
            return ExitCode::FAILURE;
        }
        Err(e) => {
            tracing::error!(error = %e, "persistence init failed");
            return ExitCode::FAILURE;
        }
    };
    let signer = match &config.bookmark_secret_file {
        Some(path) => match load_secret_0600(path, SecretPurpose::ServiceHmac) {
            Ok(raw) if raw.len() >= 32 => {
                let mut key = [0u8; 32];
                key.copy_from_slice(&raw[..32]);
                Some(of_sql::bookmark::BookmarkSigner::new(key))
            }
            Ok(_) => {
                tracing::error!(path = %path.display(), "bookmark secret shorter than 32 bytes");
                return ExitCode::FAILURE;
            }
            Err(e) => {
                tracing::error!(error = %e, path = %path.display(),
                    "bookmark secret unusable");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
    let mut cfg = config.persistence.persist_config();
    cfg.holder = "of-sql-time-travel".into();
    let db_root = config.db_root.clone();
    let retention = config.persistence.time_travel_retention_ms;
    let persister = std::sync::Arc::new(
        of_sql::persist::Persister::new(
            store,
            cfg,
            Arc::new(of_sql::clock::SystemClock),
            db_root,
            ResourceKind::D1,
        )
        .with_time_travel_retention(retention)
        .with_retained_snapshot_max_bytes(config.persistence.retained_snapshot_max_bytes),
    );
    let db = database_id.to_string();
    let bookmark = bookmark.map(str::to_string);
    let outcome = tokio::task::spawn_blocking(move || {
        restore(
            &persister,
            &db,
            at_ms,
            bookmark.as_deref(),
            signer.as_ref(),
            dry_run,
        )
    })
    .await;
    match outcome {
        Ok(Ok(o)) => {
            if json_out {
                match serde_json::to_string_pretty(&o) {
                    Ok(s) => println!("{s}"),
                    Err(_) => return ExitCode::FAILURE,
                }
            } else {
                println!(
                    "{} {} -> epoch {} lsn {} (at {} ms), snapshot {}, segments {}",
                    if o.dry_run {
                        "would restore"
                    } else {
                        "restored"
                    },
                    o.database_id,
                    o.new_epoch,
                    o.new_lsn,
                    o.resolved_at_ms,
                    o.snapshot_lsn
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "none".into()),
                    o.segments_replayed
                );
                if let Some(bm) = &o.previous_bookmark {
                    println!("previous bookmark: {bm}");
                }
                if let Some(bm) = &o.new_bookmark {
                    println!("new bookmark: {bm}");
                }
                if o.lease_release_pending {
                    println!(
                        "warning: lease release failed; the restore lease remains held until {} ms",
                        o.lease_release_expires_at_ms
                            .map(|n| n.to_string())
                            .unwrap_or_else(|| "unknown".into())
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Ok(Err(e)) => {
            tracing::error!(db = %database_id, error = %e, "time travel failed");
            ExitCode::FAILURE
        }
        Err(e) => {
            tracing::error!(error = %e, "time travel task panicked/join failed");
            ExitCode::FAILURE
        }
    }
}

/// `of-sql promote --check`: read-only promotion preflight. Never CASes the
/// manifest or mutates the follower; exits non-zero unless `ready:true`.
async fn run_promote_check(config_path: PathBuf) -> ExitCode {
    use of_sql::follower::{Follower, FollowerServiceConfig};
    use of_sql::paths::ResourceKind;
    use std::sync::Arc;

    let raw = match std::fs::read(&config_path) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, path = %config_path.display(), "failed to read follower config");
            return ExitCode::FAILURE;
        }
    };
    let config: FollowerServiceConfig = match serde_json::from_slice(&raw).or_else(|_| {
        toml::from_str::<FollowerServiceConfig>(std::str::from_utf8(&raw).unwrap_or(""))
    }) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "follower config parse failed (JSON or TOML expected)");
            return ExitCode::FAILURE;
        }
    };
    if let Err(field) = config.validate() {
        tracing::error!(field, "invalid follower config");
        return ExitCode::FAILURE;
    }
    let store = match of_sql::service::open_object_store(&config.persistence) {
        Ok(Some(s)) => s,
        Ok(None) => {
            tracing::error!("promotion check requires persistence.backend fs|s3");
            return ExitCode::FAILURE;
        }
        Err(e) => {
            tracing::error!(error = %e, "follower persistence init failed (fail closed)");
            return ExitCode::FAILURE;
        }
    };
    let clock: Arc<dyn of_sql::clock::Clock> = Arc::new(of_sql::clock::SystemClock);
    let follower = match Follower::new(
        store.clone(),
        ResourceKind::D1,
        config.follower.database_id.clone(),
        config.db_root.clone(),
        clock,
    ) {
        Ok(f) => f.with_retain_generations(config.follower.retain_generations),
        Err(e) => {
            tracing::error!(error = %e, "follower init failed");
            return ExitCode::FAILURE;
        }
    };
    match follower.promotion_readiness() {
        Ok(r) => {
            let plan = if r.ready {
                follower.promotion_plan().ok().map(|p| {
                    serde_json::json!({
                        "expectedEpoch": p.expected_epoch,
                        "expectedLsn": p.expected_lsn,
                        "nextEpoch": p.next_epoch,
                        "generation": p.generation,
                        "chain": p.chain,
                    })
                })
            } else {
                None
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "readiness": r,
                    "plan": plan,
                }))
                .unwrap_or_default()
            );
            if r.ready {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            tracing::error!(error = %e, "promotion readiness failed");
            ExitCode::FAILURE
        }
    }
}

/// `of-sql takeover`: rebuild the newest committed object-store image on this
/// writer root and CAS it into epoch `expect_epoch + 1`. The command is offline
/// maintenance: run it before `of-sql serve` opens the database on this node.
async fn run_takeover(args: &[String]) -> ExitCode {
    let config_path = arg_value(args, "--config")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("OF_SQL_CONFIG").map(PathBuf::from));
    let Some(config_path) = config_path else {
        eprintln!("usage: of-sql takeover --config <writer.toml> --database <id> --expect-epoch <n> [--json]");
        return ExitCode::FAILURE;
    };
    let Some(database_id) = arg_value(args, "--database").map(str::to_string) else {
        eprintln!("of-sql takeover: --database <id> is required");
        return ExitCode::FAILURE;
    };
    let Some(raw_epoch) = arg_value(args, "--expect-epoch") else {
        eprintln!("of-sql takeover: --expect-epoch <n> is required");
        return ExitCode::FAILURE;
    };
    let expected_epoch = match raw_epoch.parse::<u64>() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("of-sql takeover: --expect-epoch must be u64: {e}");
            return ExitCode::FAILURE;
        }
    };
    let json_out = args.iter().any(|a| a == "--json");
    let raw = match std::fs::read(&config_path) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, path = %config_path.display(), "failed to read writer config");
            return ExitCode::FAILURE;
        }
    };
    let config: ServiceConfig = match serde_json::from_slice(&raw)
        .or_else(|_| toml::from_str::<ServiceConfig>(std::str::from_utf8(&raw).unwrap_or("")))
    {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "writer config parse failed (JSON or TOML expected)");
            return ExitCode::FAILURE;
        }
    };
    if let Err(field) = config.validate() {
        tracing::error!(field, "invalid writer config");
        return ExitCode::FAILURE;
    }
    let persister = match build_d1_persister(&config) {
        Ok(Some(persister)) => persister,
        Ok(None) => {
            tracing::error!("takeover requires persistence.backend fs|s3");
            return ExitCode::FAILURE;
        }
        Err(e) => {
            tracing::error!(error = %e, "persistence init failed (fail closed)");
            return ExitCode::FAILURE;
        }
    };
    let work_parent = of_sql::takeover::default_work_parent(&config.db_root);
    let db = database_id.clone();
    let takeover_persister = persister.clone();
    let outcome = match tokio::task::spawn_blocking(move || {
        of_sql::takeover::takeover_from_store(
            &takeover_persister,
            &db,
            expected_epoch,
            &work_parent,
        )
    })
    .await
    {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(e)) => {
            tracing::error!(db = %database_id, error = %e, "takeover failed");
            return ExitCode::FAILURE;
        }
        Err(e) => {
            tracing::error!(db = %database_id, error = %e, "takeover task failed");
            return ExitCode::FAILURE;
        }
    };
    let mut handle = outcome.writer.handle.clone();
    let released = match persister.release(&database_id, &mut handle, persister.clock().now_ms()) {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(db = %database_id, error = %e,
                "takeover succeeded but the lease release failed; a later claim waits for expiry");
            false
        }
    };
    if json_out {
        let body = serde_json::json!({
            "takeover": outcome,
            "released": released,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&body).unwrap_or_default()
        );
    } else {
        println!(
            "took over {} from epoch {} lsn {} to epoch {} lsn {} ({}); writer image {}",
            database_id,
            outcome.writer.previous_epoch,
            outcome.writer.previous_lsn,
            outcome.writer.epoch,
            outcome.writer.lsn,
            if outcome.writer.resumed {
                "resumed"
            } else {
                "new CAS"
            },
            outcome.writer.db_file.display()
        );
    }
    ExitCode::SUCCESS
}

/// `of-sql promote`: CAS the manifest to a new writer epoch from a caught-up
/// follower generation and adopt that generation as the writer's local image.
///
/// The writer lease is released at the end so a separate `of-sql serve`
/// process (same `[persistence]`, `dbRoot` = `--writer-db-root`) can claim it
/// immediately. The old writer is fenced by the manifest CAS.
async fn run_promote(
    config_path: PathBuf,
    writer_db_root: Option<PathBuf>,
    json_out: bool,
) -> ExitCode {
    use of_sql::follower::{Follower, FollowerServiceConfig};
    use of_sql::paths::ResourceKind;
    use std::sync::Arc;

    let raw = match std::fs::read(&config_path) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, path = %config_path.display(), "failed to read follower config");
            return ExitCode::FAILURE;
        }
    };
    let config: FollowerServiceConfig = match serde_json::from_slice(&raw).or_else(|_| {
        toml::from_str::<FollowerServiceConfig>(std::str::from_utf8(&raw).unwrap_or(""))
    }) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "follower config parse failed (JSON or TOML expected)");
            return ExitCode::FAILURE;
        }
    };
    if let Err(field) = config.validate() {
        tracing::error!(field, "invalid follower config");
        return ExitCode::FAILURE;
    }
    let store = match of_sql::service::open_object_store(&config.persistence) {
        Ok(Some(s)) => s,
        Ok(None) => {
            tracing::error!("promotion requires persistence.backend fs|s3");
            return ExitCode::FAILURE;
        }
        Err(e) => {
            tracing::error!(error = %e, "follower persistence init failed (fail closed)");
            return ExitCode::FAILURE;
        }
    };
    let clock: Arc<dyn of_sql::clock::Clock> = Arc::new(of_sql::clock::SystemClock);
    let follower = match Follower::new(
        store.clone(),
        ResourceKind::D1,
        config.follower.database_id.clone(),
        config.db_root.clone(),
        clock.clone(),
    ) {
        Ok(f) => f.with_retain_generations(config.follower.retain_generations),
        Err(e) => {
            tracing::error!(error = %e, "follower init failed");
            return ExitCode::FAILURE;
        }
    };
    let writer_root = writer_db_root.unwrap_or_else(|| config.db_root.clone());
    let persister = of_sql::persist::Persister::new(
        store,
        config.persistence.persist_config(),
        clock,
        writer_root,
        ResourceKind::D1,
    )
    .with_retained_snapshot_max_bytes(config.persistence.retained_snapshot_max_bytes);

    let db = config.follower.database_id.clone();
    let outcome = match follower.promote(&persister) {
        Ok(o) => o,
        Err(e) => {
            tracing::error!(db = %db, error = %e, "promotion failed");
            return ExitCode::FAILURE;
        }
    };
    let mut handle = outcome.handle.clone();
    let released = match persister.release(&db, &mut handle, persister.clock().now_ms()) {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(db = %db, error = %e,
                "promotion succeeded but the lease release failed; a later claim waits for expiry");
            false
        }
    };

    if json_out {
        let body = serde_json::json!({
            "promoted": outcome,
            "released": released,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&body).unwrap_or_default()
        );
    } else {
        println!(
            "promoted {} from epoch {} lsn {} to epoch {} lsn {} ({}); writer image {}",
            db,
            outcome.previous_epoch,
            outcome.previous_lsn,
            outcome.epoch,
            outcome.lsn,
            if outcome.resumed {
                "resumed"
            } else {
                "new CAS"
            },
            outcome.db_file.display()
        );
    }
    ExitCode::SUCCESS
}

/// `of-sql follower`: tail the object-store chain into immutable local generations.
///
/// The follower never takes the writer lease and never writes to the object store. It publishes
/// `{dbRoot}/{databaseId}/follower-state.json` as its watermark; readers open the generation named
/// there with `Follower::open_readonly` (`immutable=1`).
async fn run_follower(config_path: PathBuf) -> ExitCode {
    use of_sql::follower::{Follower, FollowerServiceConfig};
    use of_sql::paths::ResourceKind;
    use std::sync::Arc;

    let raw = match std::fs::read(&config_path) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, path = %config_path.display(), "failed to read follower config");
            return ExitCode::FAILURE;
        }
    };
    let config: FollowerServiceConfig = match serde_json::from_slice(&raw).or_else(|_| {
        toml::from_str::<FollowerServiceConfig>(std::str::from_utf8(&raw).unwrap_or(""))
    }) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "follower config parse failed (JSON or TOML expected)");
            return ExitCode::FAILURE;
        }
    };
    if let Err(field) = config.validate() {
        tracing::error!(field, "invalid follower config");
        return ExitCode::FAILURE;
    }
    let store = match of_sql::service::open_object_store(&config.persistence) {
        Ok(Some(s)) => s,
        Ok(None) => {
            tracing::error!("follower requires persistence.backend fs|s3");
            return ExitCode::FAILURE;
        }
        Err(e) => {
            tracing::error!(error = %e, "follower persistence init failed (fail closed)");
            return ExitCode::FAILURE;
        }
    };
    let clock: Arc<dyn of_sql::clock::Clock> = Arc::new(of_sql::clock::SystemClock);
    let follower = match Follower::new(
        store.clone(),
        ResourceKind::D1,
        config.follower.database_id.clone(),
        config.db_root.clone(),
        clock,
    ) {
        Ok(f) => Arc::new(f.with_retain_generations(config.follower.retain_generations)),
        Err(e) => {
            tracing::error!(error = %e, "follower init failed");
            return ExitCode::FAILURE;
        }
    };
    tracing::info!(
        db = %config.follower.database_id,
        root = %config.db_root.display(),
        poll_ms = config.follower.poll_interval_ms,
        "of-sql follower starting"
    );

    // Optional read-only D1 wire listener. Reads are served from the current immutable
    // generation; the provider routes eligible queries here when `ofSql.replicas` is set.
    let shutdown = Arc::new(tokio::sync::Notify::new());
    let mut server: Option<tokio::task::JoinHandle<()>> = None;
    if config.unix_dir.is_some() || config.listen_tcp.is_some() {
        let auth_path = config
            .auth_secret_file
            .as_ref()
            .expect("validated: authSecretFile required when serving");
        let auth_secret = match load_secret_0600(auth_path, SecretPurpose::ServiceHmac) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(error = %e, path = %auth_path.display(),
                    "follower auth secret file unusable");
                return ExitCode::FAILURE;
            }
        };
        let mut state = of_sql::replica::ReplicaState::new(follower.clone())
            .with_auth(of_sql::service::ServiceAuth::new(auth_secret.clone()));
        if let Some(path) = &config.bookmark_secret_file {
            let raw = match load_secret_0600(path, SecretPurpose::ServiceHmac) {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!(error = %e, path = %path.display(),
                        "follower bookmark secret file unusable");
                    return ExitCode::FAILURE;
                }
            };
            if raw.len() < 32 {
                tracing::error!(path = %path.display(), "bookmark secret shorter than 32 bytes");
                return ExitCode::FAILURE;
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&raw[..32]);
            state = state.with_signer(of_sql::bookmark::BookmarkSigner::new(key));
        }
        let mut app = of_sql::replica::app(state);
        if let Some(root) = config.promote_writer_db_root.clone() {
            let persister = Arc::new(
                of_sql::persist::Persister::new(
                    store.clone(),
                    config.persistence.persist_config(),
                    Arc::new(of_sql::clock::SystemClock),
                    root,
                    ResourceKind::D1,
                )
                .with_retained_snapshot_max_bytes(config.persistence.retained_snapshot_max_bytes),
            );
            app = app.merge(of_sql::promote_http::router(
                follower.clone(),
                persister,
                of_sql::service::ServiceAuth::new(auth_secret),
            ));
            tracing::warn!(
                db = %config.follower.database_id,
                "follower promote endpoint enabled (writer CAS + local adoption)"
            );
        }
        let stop = shutdown.clone();
        if let Some(dir) = &config.unix_dir {
            if let Err(e) = of_securefs::ensure_secure_dir(dir) {
                tracing::error!(error = %e, "follower unixDir unusable");
                return ExitCode::FAILURE;
            }
            let path = dir.join("of-sql-replica.sock");
            let _ = std::fs::remove_file(&path);
            let std_listener = match of_securefs::bind_unix_private(&path, 0o600) {
                Ok(l) => l,
                Err(e) => {
                    tracing::error!(error = %e, "follower unix bind failed");
                    return ExitCode::FAILURE;
                }
            };
            std_listener.set_nonblocking(true).ok();
            let listener = match tokio::net::UnixListener::from_std(std_listener) {
                Ok(l) => l,
                Err(e) => {
                    tracing::error!(error = %e, "follower unix listener conversion failed");
                    return ExitCode::FAILURE;
                }
            };
            tracing::info!(path = %path.display(), "follower replica listening (unix)");
            server = Some(tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async move { stop.notified().await })
                    .await;
            }));
        } else {
            let addr: std::net::SocketAddr = config
                .listen_tcp
                .as_ref()
                .expect("validated")
                .parse()
                .expect("validated");
            let listener = match tokio::net::TcpListener::bind(addr).await {
                Ok(l) => l,
                Err(e) => {
                    tracing::error!(error = %e, %addr, "follower replica bind failed");
                    return ExitCode::FAILURE;
                }
            };
            tracing::info!(%addr, "follower replica listening (tcp)");
            server = Some(tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async move { stop.notified().await })
                    .await;
            }));
        }
    }

    let mut sigterm = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(_) => {
            tracing::error!("failed to install SIGTERM handler");
            return ExitCode::FAILURE;
        }
    };
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(
        config.follower.poll_interval_ms,
    ));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await; // consume the immediate first tick; an initial sync runs below

    loop {
        let f = follower.clone();
        let result = tokio::task::spawn_blocking(move || f.sync_once()).await;
        match result {
            Ok(Ok(report)) => {
                if report.progressed() {
                    tracing::info!(
                        db = %follower.database_id(),
                        bootstrapped = report.bootstrapped,
                        applied = report.segments_applied,
                        from_lsn = report.from_lsn,
                        to_lsn = report.to_lsn,
                        head_lsn = report.head_lsn,
                        caught_up = report.caught_up(),
                        "follower sync"
                    );
                } else if !report.caught_up() {
                    tracing::debug!(
                        db = %follower.database_id(),
                        head_lsn = report.head_lsn,
                        "follower idle (no progress)"
                    );
                }
            }
            Ok(Err(e)) => tracing::warn!(
                db = %follower.database_id(),
                error = %e,
                "follower sync failed; retrying on the next poll"
            ),
            Err(e) => tracing::warn!(
                db = %follower.database_id(),
                error = %e,
                "follower sync task panicked/join failed"
            ),
        }
        tokio::select! {
            _ = sigterm.recv() => {
                tracing::info!(db = %follower.database_id(), "SIGTERM; follower stopping");
                break;
            }
            _ = tick.tick() => {}
        }
    }
    shutdown.notify_waiters();
    if let Some(task) = server {
        if tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .is_err()
        {
            tracing::warn!("follower replica shutdown timed out");
        }
    }
    ExitCode::SUCCESS
}

/// T36b: shutdown sequence -- closing rejects new requests -> drain in-flight -> CAS-release all
/// leases (the next holder takes over immediately, without waiting for the lease to expire naturally). The total
/// lease-release budget is 5s; a stuck store also does not delay shutdown.
const RELEASE_LEASE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

async fn shutdown_sequence(state: &std::sync::Arc<AppState>, drain: std::time::Duration) {
    tracing::info!("SIGTERM; closing to new requests, draining in-flight transactions");
    state.registry.begin_shutdown();
    tokio::time::timeout(drain, state.drain()).await.ok();
    let reg = state.registry.clone();
    let released = tokio::time::timeout(RELEASE_LEASE_TIMEOUT, async move {
        tokio::task::spawn_blocking(move || {
            reg.release_leases(std::time::Instant::now() + RELEASE_LEASE_TIMEOUT);
        })
        .await
        .ok();
    })
    .await;
    if released.is_err() {
        tracing::warn!("lease release timed out; remaining leases expire naturally");
    }
}

/// T36: build the persistence surface from `[persistence]`.
/// `none` -> Ok(None) (the caller WARNs); `fs`/`s3` -> Persister.
/// Clock is SystemClock; holder defaults to `host:pid:start_nanos`.
fn build_d1_persister(
    config: &ServiceConfig,
) -> Result<Option<std::sync::Arc<of_sql::persist::Persister>>, String> {
    use std::sync::Arc;
    let p = &config.persistence;
    // RV-R66: persistence layer on the same device as the local db = a single copy; refuse to start unless dev.
    if p.backend == "fs" {
        let root = p.fs.as_ref().ok_or("persistence.fs missing")?.root.clone();
        match of_sql::service::check_fs_durability_distinct(
            &config.db_root,
            &root,
            p.allow_same_device_durability,
        ) {
            Ok(false) => {}
            Ok(true) => tracing::warn!(
                root = %root.display(),
                "persistence.allowSameDeviceDurability is enabled: persistence fs root shares a device with dbRoot; this is dev mode and durability is NOT guaranteed (no disaster recovery)"
            ),
            Err(e) => return Err(e.to_string()),
        }
    }
    let cfg = p.persist_config();
    let clock: Arc<dyn of_sql::clock::Clock> = Arc::new(of_sql::clock::SystemClock);
    let Some(store) = of_sql::service::open_object_store(p)? else {
        return Ok(None);
    };
    Ok(Some(Arc::new(
        of_sql::persist::Persister::new(
            store,
            cfg,
            clock,
            config.db_root.clone(),
            of_sql::paths::ResourceKind::D1,
        )
        .with_time_travel_retention(config.persistence.time_travel_retention_ms)
        .with_retained_snapshot_max_bytes(config.persistence.retained_snapshot_max_bytes),
    )))
}

fn build_persister(
    config: &ServiceConfig,
) -> Result<Option<of_sql::engine::PersisterPair>, String> {
    use std::sync::Arc;
    let Some(persister) = build_d1_persister(config)? else {
        return Ok(None);
    };
    // T37r: one Persister per resource -- D1 writes `db/{id}`/`dbs/`,
    // Queue writes `q/{id}`/`queues/` (structural namespace separation).
    let queue_persister = Arc::new(
        of_sql::persist::Persister::new(
            persister.store().clone(),
            persister.config().clone(),
            persister.clock().clone(),
            of_sql::paths::queue_root_for(&config.db_root),
            of_sql::paths::ResourceKind::Queue,
        )
        .with_retained_snapshot_max_bytes(config.persistence.retained_snapshot_max_bytes),
    );
    let k2_persister = Arc::new(
        of_sql::persist::Persister::new(
            persister.store().clone(),
            persister.config().clone(),
            persister.clock().clone(),
            of_sql::paths::k2_root_for(&config.db_root),
            of_sql::paths::ResourceKind::K2,
        )
        .with_retained_snapshot_max_bytes(config.persistence.retained_snapshot_max_bytes),
    );
    // T36b/P0-B: startup self-check -- a write/read/delete probe on the object store; failure refuses startup
    // (container volume ownership/permission errors surface here as a clear startup error, rather than every
    // runtime write returning 503 "backend unavailable"). One probe per store
    // covers both kinds (the probe writes a self-check key with no resource prefix).
    // MIG-9: in-process bounded retry -- on real hardware R2 cold-start `send: error` was observed
    // to self-heal after 1-3 pod CrashLoops; now exponential backoff inside the startup thread
    // (0.5s start, x2, capped at 8s, 60s budget, configurable). During retries the port is unbound
    // -> readiness is naturally not-ready; startupProbe decides, so liveness does not declare it dead.
    // Auth-class (403) / non-retryable errors return immediately without spending the budget. Error text in logs goes through
    // sanitize to strip embedded URLs, so credentials/signatures never enter logs (SigV4 uses headers).
    let retry = of_sql::persist::SelfCheckRetry {
        budget: std::time::Duration::from_millis(config.persistence.self_check_budget_ms),
        initial_backoff: std::time::Duration::from_millis(
            config.persistence.self_check_initial_backoff_ms,
        ),
        max_backoff: std::time::Duration::from_millis(config.persistence.self_check_max_backoff_ms),
    };
    persister
        .self_check_with_retry(&retry, |attempt, elapsed, next_backoff, e| {
            tracing::warn!(
                attempt,
                elapsed_ms = elapsed.as_millis() as u64,
                next_backoff_ms = next_backoff.as_millis() as u64,
                error = %of_sql::persist::sanitize_self_check_error(&e.to_string()),
                "persistence self-check retryable failure, backing off"
            );
        })
        .map_err(|e| {
            format!(
                "persistence store self-check failed: {}",
                of_sql::persist::sanitize_self_check_error(&e.to_string())
            )
        })?;
    Ok(Some(of_sql::engine::PersisterPair {
        d1: persister,
        queue: queue_persister,
        k2: k2_persister,
    }))
}
