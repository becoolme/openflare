//! `of-host` — per-tenant workerd supervisor + local HTTP ingress.
//!
//! Startup sequence (fail closed at every step):
//! 1. `--config <toml>` → validated [`HostConfig`].
//! 2. Secure-directory checks on `work_dir` / `cache_dir` (0700, owned).
//! 3. `FileDesiredStore` restores the durable revision fence (when configured)
//!    and loads + verifies the `compute.desired` snapshot
//!    (signature/revision/scope/expiry — verification lives in
//!    `snapshot-protocol`, never re-implemented here). A corrupt fence or a
//!    host with no valid snapshot refuses to start.
//! 4. Assembler + `SupervisorHost` converge tenants; each tenant's
//!    ingress routes go live only once its generation is ready (a
//!    switching or `SwitchFailed` tenant keeps its previous routes).
//! 5. Poll loop: snapshot reload → converge → route swap. Reload
//!    failures keep the last good snapshot (logged, never fatal).
//! 6. SIGTERM/SIGINT → stop accepting ingress requests → per-tenant
//!    drain (30 s cap, SIGTERM then SIGKILL per child) → exit.
//!
//! Logs are structured (JSON, env-filter) and never contain secrets —
//! `SecretValue` has no `Display` and a redacted `Debug`.

use of_host::artifact::{BundleCache, BundleSource, DirBundleSource};
use of_host::assemble::Assembler;
use of_host::config::HostConfig;
use of_host::desired::{DesiredSource, HostDesiredStore};
use of_host::ingress::{self, IngressState};
use of_host::supervisor::{SupervisorDeps, SupervisorHost, TenantRegistry};
use of_provider::FileDesiredStore;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    // T16/B3: `of-host render-params` — derive the capnp render-params
    // JSON from facade/manifest.json (debug/export tool; the running
    // path derives the same document from `[render] facadeManifest`).
    if args.get(1).map(|a| a.as_str()) == Some("render-params") {
        return render_params(&args[2..]);
    }
    let mut config_path: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--config" | "-c" => {
                config_path = args.get(i + 1).map(PathBuf::from);
                i += 2;
            }
            other if !other.starts_with('-') => {
                config_path = Some(PathBuf::from(other));
                i += 1;
            }
            _ => i += 1,
        }
    }
    let Some(config_path) = config_path else {
        eprintln!("usage: of-host --config <config.toml>");
        return ExitCode::from(2);
    };
    let config = match HostConfig::load(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("of-host: {e}");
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
    // Extra plane CA anchors (OF_TLS_EXTRA_CA_FILE) must be in place before
    // any HTTPS client is built. A configured but unusable bundle is fatal.
    match of_tls::init_from_env() {
        Ok(0) => {}
        Ok(n) => tracing::info!(anchors = n, "extra TLS trust anchors loaded"),
        Err(e) => {
            tracing::error!(error = %e, "extra TLS trust anchors unusable");
            eprintln!("of-host: {e}");
            return ExitCode::from(2);
        }
    }
    // PREVIEW ACCESS: resolve the domain + verification key at startup
    // (after the subscriber, so the "domain without a secret" warning
    // is actually emitted). A configured-but-broken secret fails
    // startup (fail closed); a domain without a token secret leaves
    // preview serving off. The key file path travels with the routing
    // so the running host re-loads it when it rotates -- a rotated key
    // revokes outstanding preview tokens without a restart (issue
    // #685). The key is never logged.
    let preview_routing = match config.preview.routing() {
        Ok(routing) => routing,
        Err(e) => {
            eprintln!("of-host: {e}");
            return ExitCode::from(2);
        }
    };
    // RV-R66: DO/workflow state must have an off-host copy unless the dev
    // waiver is explicit (never a silent single-copy production run).
    if let Some(msg) = config.durability_posture_error() {
        eprintln!("of-host: {msg}");
        return ExitCode::from(2);
    }
    if config.allow_local_durability && config.do_storage_dir.is_some() {
        tracing::warn!("allowLocalDurability=true: DO/workflow state is single-copy (dev only)");
    }
    // T13/M2: `[isolation]` needs euid 0 (launch drops uid/gid via
    // setgroups/setgid/setuid). Refuse NOW rather than latching
    // every tenant SwitchFailed — a configured-but-unusable mode is
    // a startup failure, never a slow per-tenant crash loop.
    // SAFETY: geteuid(2) has no preconditions and cannot fail.
    if config.isolation.is_some() && unsafe { libc::geteuid() } != 0 {
        eprintln!("of-host: [isolation] requires euid 0 (setuid/setgid at launch)");
        return ExitCode::from(2);
    }
    if let Err(code) = run(config, preview_routing) {
        return code;
    }
    ExitCode::SUCCESS
}

/// `render-params --facade-manifest <p> --provider-socket <unix path>
///   --system-compat-date <YYYY-MM-DD> [--system-compat-flag <f>]...
///   [--egress-policy <json>] --out <file>`
///
/// Emits the params-file document `emit_mode` would derive. Fails
/// closed on any malformed input (manifest schema, socket path,
/// compat values) — the output is never half-written (atomic write).
fn render_params(args: &[String]) -> ExitCode {
    let mut manifest: Option<PathBuf> = None;
    let mut socket: Option<String> = None;
    let mut compat_date: Option<String> = None;
    let mut compat_flags: Vec<String> = Vec::new();
    let mut egress_policy: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let next = |i: &mut usize| -> Option<String> {
            *i += 1;
            args.get(*i).cloned()
        };
        match args[i].as_str() {
            "--facade-manifest" => manifest = next(&mut i).map(PathBuf::from),
            "--provider-socket" => socket = next(&mut i),
            "--system-compat-date" => compat_date = next(&mut i),
            "--system-compat-flag" => {
                if let Some(f) = next(&mut i) {
                    compat_flags.push(f);
                }
            }
            "--egress-policy" => egress_policy = next(&mut i).map(PathBuf::from),
            "--out" => out = next(&mut i).map(PathBuf::from),
            other => {
                eprintln!("of-host render-params: unknown argument {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let (Some(manifest), Some(socket), Some(compat_date), Some(out)) =
        (manifest, socket, compat_date, out)
    else {
        eprintln!(
            "usage: of-host render-params --facade-manifest <p> --provider-socket <path> \
             --system-compat-date <YYYY-MM-DD> [--system-compat-flag <f>]... \
             [--egress-policy <json>] --out <file>"
        );
        return ExitCode::from(2);
    };
    match of_host::config::params_json_from_manifest(
        &manifest,
        &socket,
        &compat_date,
        &compat_flags,
        egress_policy.as_ref(),
    ) {
        Ok(doc) => {
            let text = serde_json::to_string_pretty(&doc).unwrap_or_default();
            if of_securefs::atomic_write(&out, text.as_bytes(), 0o644).is_err() {
                eprintln!("of-host render-params: write failed");
                return ExitCode::from(2);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("of-host render-params: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(
    config: HostConfig,
    preview_routing: Option<of_host::config::PreviewRouting>,
) -> Result<(), ExitCode> {
    for dir in [&config.work_dir, &config.cache_dir] {
        of_securefs::ensure_secure_dir(dir).map_err(|e| {
            // io::Error only contains errno/cause and safety-check info (path, owner/mode),
            // not secrets or config content.
            tracing::error!(dir = %dir.display(), error = %e, "secure directory check failed");
            ExitCode::from(2)
        })?;
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| {
            tracing::error!("tokio runtime init failed");
            ExitCode::from(2)
        })?;
    runtime.block_on(run_async(config, preview_routing))
}

async fn run_async(
    config: HostConfig,
    preview_routing: Option<of_host::config::PreviewRouting>,
) -> Result<(), ExitCode> {
    // M7: bind the metrics listener and publish cell identity BEFORE the
    // initial-snapshot wait. The cell is not ready until the controller
    // delivers the first snapshot, but the process must be observable
    // while it waits: a probe on the metrics port distinguishes "waiting
    // for desired" from "crashed", and never deadlocks on the snapshot.
    let registry = TenantRegistry::new();
    if let Some(metrics_addr) = &config.metrics_listen {
        let addr: std::net::SocketAddr = metrics_addr.parse().map_err(|_| {
            tracing::error!("metricsListen is not a socket addr");
            ExitCode::from(2)
        })?;
        let metrics_listener = TcpListener::bind(addr).await.map_err(|e| {
            tracing::error!(error = %e, "metrics listen failed");
            ExitCode::from(2)
        })?;
        let metrics_router = of_host::metrics::router(registry.clone());
        tokio::spawn(async move {
            let _ = axum::serve(metrics_listener, metrics_router).await;
        });
        tracing::info!(%metrics_addr, "metrics listener bound");
    }
    // B12: build-info gauge.
    // T28/H2: cell identity — process config is the single source;
    // exported as a const label on every emitted series so scraped
    // data self-identifies (no pod-label/scrape relabel second source).
    of_host::metrics::registry().set_const_label("cell_id", config.effective_cell_id());
    of_host::metrics::registry().set(
        "of_host_build_info",
        &[("version", env!("CARGO_PKG_VERSION"))],
        1.0,
    );
    let store = FileDesiredStore::new(
        &config.desired.path,
        &config.cell_id,
        config.desired.trusted_keys.clone(),
        config.desired.grace_versions,
    );
    let store = match &config.desired.fence_file {
        Some(fence_file) => match store.with_fence_file(fence_file) {
            Ok(store) => store,
            Err(error) => {
                tracing::error!(
                    %error,
                    path = %fence_file.display(),
                    "revision fence unreadable; refusing to start"
                );
                return Err(ExitCode::from(2));
            }
        },
        None => store,
    };
    // Absent file = the cell-controller has not delivered the first
    // snapshot yet (start race / cell without a publication): wait
    // in-process, bounded, NOT ready. Present-but-untrusted = refuse.
    if let Err(e) = of_host::initial_snapshot::wait_for_initial_snapshot(
        || store.reload(chrono::Utc::now()),
        of_host::initial_snapshot::INITIAL_SNAPSHOT_WAIT,
        of_host::initial_snapshot::INITIAL_SNAPSHOT_POLL_MIN,
        of_host::initial_snapshot::INITIAL_SNAPSHOT_POLL_MAX,
    )
    .await
    {
        tracing::error!(error = %e, "initial snapshot load failed; refusing to start");
        return Err(ExitCode::from(2));
    }
    let desired_source: Arc<dyn DesiredSource> = Arc::new(HostDesiredStore::new(store));

    let emit_mode = config.emit_mode().map_err(|e| {
        tracing::error!(error = %e, "render config invalid");
        ExitCode::from(2)
    })?;
    let cache = Arc::new(BundleCache::new(&config.cache_dir));
    // System (facade) modules are image-baked, not published artifacts
    // (the CP bundle route will never serve them): verify each against
    // the manifest and seed the object cache BEFORE any tenant
    // assembles. Any failure refuses startup (fail closed).
    if let Some(manifest_path) = &config.render.facade_manifest {
        match of_host::system_seed::seed_system_modules(&cache, manifest_path) {
            Ok(n) => tracing::info!(seeded = n, "system modules verified and seeded"),
            Err(e) => {
                tracing::error!(error = %e, manifest = %manifest_path.display(), "system module seeding failed; refusing to start");
                return Err(ExitCode::from(2));
            }
        }
    }
    // T15/B2: `[bundles]` configured → pull from the control-plane
    // route (verified digest, bounded retries); absent → local dir
    // source (dev fixtures only).
    let source: Arc<dyn BundleSource> = match &config.bundles {
        // T17: `[bundles] dir` — local directory source (standalone
        // mode reads of-local's objects/ directly, same contract).
        Some(b) if b.dir.is_some() => {
            Arc::new(DirBundleSource::new(b.dir.clone().expect("dir checked")))
        }
        Some(b) => {
            let http_config = match b.to_http_config() {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!(error = %e, "bundles config invalid; refusing to start");
                    return Err(ExitCode::from(2));
                }
            };
            match of_host::bundle_http::HttpBundleSource::new(http_config) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    tracing::error!(error = %e, "bundle source init failed; refusing to start");
                    return Err(ExitCode::from(2));
                }
            }
        }
        None => Arc::new(DirBundleSource::new(config.cache_dir.join("source"))),
    };
    // T21: `[assets]` configured → materializer bound to the shared
    // store; pull source only when baseUrl+tokenFile are set
    // (standalone relies on `of deploy` pre-materialization). Absent
    // config → ASSETS bindings fail closed at assemble.
    let asset_sync = match &config.assets {
        Some(a) => {
            let store = match of_provider::assets::AssetStore::open(&a.dir) {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!(error = %e, "assets store init failed; refusing to start");
                    return Err(ExitCode::from(2));
                }
            };
            let source: Arc<dyn of_host::asset_sync::AssetSource> = match a.pull_source() {
                Ok(Some(s)) => Arc::new(s),
                Ok(None) => Arc::new(of_host::asset_sync::AbsentAssetSource),
                Err(e) => {
                    tracing::error!(error = %e, "assets config invalid; refusing to start");
                    return Err(ExitCode::from(2));
                }
            };
            Some(Arc::new(of_host::asset_sync::AssetSync::new(store, source)))
        }
        None => None,
    };
    // P3c-1: DO storage root — declared by config; the assembler
    // creates per-tenant/worker dirs under it before launch. Absent
    // → DO tenants fail closed at assemble (never silently in-memory).
    let mut assembler = Assembler::new_with_assets(
        config.workerd_binary.clone(),
        config.work_dir.clone(),
        cache,
        source,
        emit_mode,
        config.base_env.clone(),
        config.limits.resource_limits(),
        config.render.extra_args.clone(),
        // T17/F1: vars/secrets re-read per converge (0600 re-verified).
        config.render_inputs_provider(),
        asset_sync,
    );
    if let Some(root) = &config.do_storage_dir {
        assembler = assembler.with_do_storage(root.clone());
    }
    // Per-worker quotas: `render.quotas` states that this host's
    // workerd enforces the OF `limits` block. Off ⇒ a tenant declaring
    // a limit fails at assemble (never silently unlimited).
    assembler = assembler.with_quotas(config.render.quotas);
    // H5-r1: platform mode derives every tenant's binding-backend
    // socket under the provider listenerDir (config validate already
    // rejected verbatim-socket+assignmentFile and socket+dir combos).
    if let Some(dir) = &config.render.binding_backend_dir {
        assembler = assembler.with_binding_backend_dir(dir.clone());
    }
    // M2.2: container-agent sockets are per-tenant, like binding-backend.
    if let Some(dir) = &config.render.container_agent_dir {
        assembler = assembler.with_container_agent_dir(dir.clone());
    }
    // Standalone containers: `containerService` bindings and ingress
    // container routes dial the same runner socket root.
    assembler = assembler.with_container_runtime_dir(
        config
            .render
            .container_runtime_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(of_host::ingress::DEFAULT_CONTAINER_RUNTIME_DIR)),
    );
    // T13/M2: `[isolation]` — per-tenant uid/gid; requires euid 0 at
    // launch (the launcher fails closed otherwise — see launch.rs).
    if let Some(iso) = &config.isolation {
        assembler = assembler.with_isolation(of_host::assemble::IsolationPolicy {
            base: iso.base,
            span: iso.span,
            uid_registry: iso.uid_registry.clone(),
        });
    }
    // W6: workflow-storage deletion endpoint lives on this same
    // control listener — absent → the capnp `of-wfdel` external is
    // not emitted and the engine loopback shim answers 501 explicitly.
    // Worker logs: the hub shares the control listener (tail workers
    // reach it through the `of-logsink` external; cell-controller
    // drains it). No control listener → no collection (fail closed).
    let log_hub = config
        .control_listen
        .as_ref()
        .map(|_| of_host::logs::LogHub::new(of_host::logs::HubLimits::default()));
    if let Some(control) = &config.control_listen {
        assembler = assembler.with_wf_delete_addr(control.clone());
        if let Some(hub) = &log_hub {
            assembler = assembler.with_log_hub(hub.clone(), config.effective_cell_id());
        }
        // #478: instance-wide request body capture kill switch.
        assembler = assembler
            .with_request_body_capture_kill_switch(config.request_body_capture_kill_switch);
    }
    // C1: `[cache]` — per-tenant Cache API unix sockets under
    // `<workDir>/cache/`. `CacheService::new` validates the limits
    // and the 0711 root contract. C1-r2 fault-domain review: an init
    // failure DEGRADES the capability instead of failing the host —
    // cache is an additive feature (absent ⇒ workerd already throws
    // `No Cache was configured`), so downgrading to "unconfigured"
    // keeps every other tenant function serving, exactly the AGENTS
    // partial-failure rule (old service stays up, new capability
    // explicitly off, observable via metric+log, never a fake store).
    // `with_cache_root` is skipped ⇒ no `cacheApiOutbound` emit.
    let cache_service = match &config.cache {
        Some(c) => {
            let root = config.work_dir.join("cache");
            let built = of_host::cache::CacheService::new(Some(root.clone()), c.limits());
            // Warn log + error counter + `of_host_cache_degraded` gauge.
            of_host::cache::record_cache_init(&built);
            match built {
                Ok(svc) => {
                    assembler = assembler.with_cache_root(root);
                    Some(Arc::new(svc))
                }
                Err(_) => None,
            }
        }
        None => None,
    };
    // [analyticsEngine] — per-tenant AE ingest sockets under
    // `<workDir>/ae/sock/`; spool + Parquet output under
    // `<workDir>/ae/`. Same degrade rule as cache: an init failure
    // downgrades the capability (tenants declaring AE bindings then
    // fail the render closed — never a fake ingest), observable via
    // log + `of_host_ae_degraded`.
    let ae_service = {
        let ae_dir = config.work_dir.join("ae");
        let sock_root = ae_dir.join("sock");
        let built = of_host::ae::AeService::new(
            Some(sock_root.clone()),
            ae_dir,
            config.analytics_engine.limits(),
        );
        of_host::ae::record_ae_init(&built);
        match built {
            Ok(svc) => {
                assembler = assembler.with_ae_root(sock_root);
                Some(Arc::new(svc))
            }
            Err(_) => None,
        }
    };
    let assembler: Arc<dyn of_host::supervisor::TenantAssembler> = Arc::new(assembler);

    // P3c-2: DO placement authority — object-store backends build a
    // CAS client + run a write/read/delete probe NOW (a configured
    // but unreachable store refuses startup, exactly like of-sql's
    // persistence self-check; NEVER a silent LocalPlacement
    // fallback). `none`/absent → LocalPlacement (standalone).
    let (placement, do_pair) = match build_placement(&config) {
        Ok(pair) => pair,
        Err(e) => {
            tracing::error!(error = %e, "placement init failed (fail closed)");
            return Err(ExitCode::from(2));
        }
    };
    let mut deps = SupervisorDeps::default();
    // Optional per-generation cgroup placement. The configuration is
    // explicit; a host without a usable delegated cgroup v2 subtree
    // degrades to uncgrouped launches with one startup warning rather
    // than refusing every tenant. Once initialization succeeds, the
    // launcher itself fails a generation whose leaf/attach breaks.
    let cgroup = config.limits.cgroup.runtime().and_then(|(root, limits)| {
        match of_host::cgroup::CgroupRuntime::initialize(root, limits) {
            Ok(runtime) => Some(runtime),
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    root = %root.display(),
                    "tenant cgroups configured but unavailable; launching without cgroup placement"
                );
                None
            }
        }
    });
    deps.launcher =
        std::sync::Arc::new(of_host::launch::ProcessWorkerdLauncher::with_cgroup(cgroup));
    deps.cache = cache_service;
    deps.ae = ae_service.clone();
    // Issue #400: same hub the assembler registers workers into —
    // the supervisor host unregisters them from it at reap.
    deps.log_hub = log_hub.clone();
    deps.placement = placement.clone();
    // P3c-2: snapshot surface (same store + concrete manifest impl)
    // + migration coordinator shared with the control listener. Sweep staging
    // unconditionally: no snapshot can be running this early in startup.
    let snap_tmp_root = config.work_dir.join("do-snap-tmp");
    let swept = of_host::do_snapshot::sweep_stale_snapshot_temps(&snap_tmp_root);
    of_host::do_snapshot::log_staging_sweep(&snap_tmp_root, swept);
    let (do_snap_ctx, do_migrator) = match &do_pair {
        Some((store, manifest)) => {
            let snap_cfg = config.do_snapshots.clone().unwrap_or_default();
            // WAL1: [doWal] — resolve clamps; out-of-range values
            // fall back to defaults with a warning (fail closed).
            let (wal_cfg, wal_warns) = config
                .do_wal
                .clone()
                .unwrap_or(of_host::config::DoWalConfig {
                    enabled: false,
                    tick_ms: 2_000,
                    max_dbs: 32,
                    max_pending_bytes: 256 << 20,
                    max_segment_bytes: 8 << 20,
                    upload_attempts: 3,
                    idle_stop_ms: 300_000,
                    flush_max_ms: 5_000,
                    tick_upload_budget_ms: 500,
                    replay_max_bytes: 1 << 30,
                    rebaseline_chain_bytes: None,
                    baseline_backoff_max_ms: 1_800_000,
                })
                .resolve();
            for w in &wal_warns {
                tracing::warn!("config: {w}");
            }
            let wal_replay_max_bytes = wal_cfg.replay_max_bytes;
            let wal = wal_cfg.enabled.then(|| {
                std::sync::Arc::new(of_host::do_wal::DoWalReplicator::new(
                    wal_cfg,
                    store.clone(),
                    config.work_dir.join("do-wal-tmp"),
                    std::sync::Arc::new(|| {
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_millis() as u64)
                            .unwrap_or(0)
                    }),
                ))
            });
            let ctx = std::sync::Arc::new(of_host::supervisor::DoSnapCtx {
                store: store.clone(),
                placement: manifest.clone(),
                tmp_root: snap_tmp_root,
                wal,
                interval_ms: snap_cfg.interval_ms(),
                jitter_ms: snap_cfg.jitter_ms(),
                departing_max_ms: snap_cfg.departing_max_ms(),
                xfer_quarantine_ms: snap_cfg.xfer_quarantine_ms(),
                departing_retry_base_ms: snap_cfg.departing_retry_base_ms(),
                departing_retry_cap_ms: snap_cfg.departing_retry_cap_ms(),
                pre_deploy_timeout_ms: snap_cfg.pre_deploy_timeout_ms(),
                pre_deploy_strict: snap_cfg.pre_deploy_strict(),
                pre_deploy_keep: snap_cfg.pre_deploy_keep(),
                pre_deploy_retention_ms: snap_cfg.pre_deploy_retention_ms(),
                pre_deploy_reuse_ms: snap_cfg.pre_deploy_reuse_ms(),
                pre_deploy_free_floor_bytes: snap_cfg.pre_deploy_free_floor_bytes(),
            });
            // P3c-2-r1: stage timeout is DERIVED from the lease
            // params (the fenced writer's worst-case stop-write
            // bound = renew cadence + kill margin + skew), never a
            // parallel constant — 60s was shorter than a 2-minute
            // lease and would time every migration out.
            let stage_ms = manifest.stop_write_bound_ms();
            let mig = std::sync::Arc::new(of_host::do_migration::Migrator {
                store: store.clone(),
                placement: manifest.clone(),
                tmp_root: config.work_dir.join("do-mig-tmp"),
                stage_timeout: std::time::Duration::from_millis(stage_ms),
                // Reservation must outlive the whole staged drive
                // (fence → dead → snap → commit → resume); 4 stages
                // of the same bound.
                reserve_ms: stage_ms.saturating_mul(4),
                poll: std::time::Duration::from_millis(100),
                wal_replay_max_bytes,
            });
            // Exports stage under the migrator tmp root and clean up via
            // drop guards; a crash mid-export leaves those behind. No export
            // runs yet at this point, so every leftover is stale.
            let swept = of_host::do_export::sweep_stale_export_temps(&mig.tmp_root);
            if swept > 0 {
                tracing::info!(swept, "do export: removed stale temp entries");
            }
            (Some(ctx), Some(mig))
        }
        None => (None, None),
    };
    // W6-r2: workflow-delete tombstones live under the host-owned
    // work_dir (0700) so they survive of-host restarts; the
    // supervisor reclaims them at serialized-DO-switch safe points.
    deps.wf_tomb_dir = config.work_dir.join("wf-del");
    deps.do_snap = do_snap_ctx;
    // RV-R53: host-level tombstone purges need the DO storage root;
    // RV-R53.4: the durable purge ledger lives beside it and resumes
    // object-store deletions across restarts.
    deps.do_storage_root = config.do_storage_dir.clone();
    deps.purge = match (&do_pair, &config.do_storage_dir) {
        (Some((store, manifest)), Some(root)) => Some(std::sync::Arc::new(
            of_host::do_purge::DoPurge::open(root, store.clone(), manifest.clone()),
        )),
        _ => None,
    };

    let mut sup_params = config.supervisor.params();
    if sup_params.do_standby && !of_host::launch::supports_do_standby(&config.workerd_binary).await
    {
        tracing::warn!(
            "supervisor.doStandbySwitch is on but this workerd has no --do-standby; \
             switching generations by config reload"
        );
        sup_params.do_standby = false;
    }
    // Scale to zero: ONE shared coordinator for every tenant actor;
    // `None` (default) keeps the supervisor byte-identical.
    sup_params.scale_to_zero = config.scale_to_zero.build();
    // MIG-13-r2/L2: cap the whole prewarm episode at 2x the ingress
    // switch-hold window — a swap that could not land inside one hold
    // deadline was never going to; the parked process dies and the
    // switch falls back to the serialized path.
    // MIG-13-r3: the cap must also cover a worst-case pre-gate
    // episode — `2*hold` alone could fire before the drain bound
    // elapsed and expire inside the gate window, pointing live
    // early-flip routes at a killed warm process (the r2 502). The
    // drain+grace+kill+margin floor therefore lives in
    // `SupervisorConfig::params()` (every caller gets it); here only
    // the hold-derived value can RAISE it further. `on_tick`
    // additionally never fires the cap while the gate is open —
    // sizing is the floor, the gate check the guard.
    if config.ingress.switch_hold_ms > 0 {
        sup_params.prewarm_ttl = sup_params
            .prewarm_ttl
            .max(Duration::from_millis(config.ingress.switch_hold_ms) * 2);
    }
    // #410: the counterpart to the prewarm raise above — a
    // serialized-DO-switch drain must fit INSIDE one hold window.
    // Hand the supervisor the same budget the ingress holds
    // requests against, so its do_switch drain deadline caps at
    // `switchHoldMs - doSwitchWaitUntilGraceMs` (upgraded sockets
    // are force-closed 1001 and never count toward that wait).
    // Holding disabled (`0`) → no cap: requests already fail fast
    // and the plain drain timeout owns the switch.
    sup_params.switch_hold_budget = if config.ingress.switch_hold_ms > 0 {
        Some(Duration::from_millis(config.ingress.switch_hold_ms))
    } else {
        None
    };
    // #1268: separate hard ceiling for the request hold; the gate
    // carries it so a switch that finishes its drain inside the cap
    // but crosses `switchHoldMs` in later stages still serves held
    // requests (up to `switchHoldMaxMs`), instead of 503ing them.
    sup_params.switch_hold_hard_budget = if config.ingress.switch_hold_ms > 0 {
        Some(Duration::from_millis(
            config.ingress.effective_switch_hold_max_ms(),
        ))
    } else {
        None
    };
    let mut host = SupervisorHost::new(registry.clone(), deps, sup_params);
    // [geoip] (default on): open the MMDB if one is already on disk;
    // the sync task below fills/refreshes it. A missing or unreadable
    // database simply yields no geo fields — never a startup error.
    let geoip = config
        .geoip
        .enabled
        .then(|| of_host::geoip::GeoIp::open(config.geoip.mmdb_path_or(&config.work_dir)));
    let ingress_state = IngressState::new(
        registry.clone(),
        Duration::from_millis(config.ingress.request_timeout_ms),
        Duration::from_millis(config.ingress.connect_timeout_ms),
        config.ingress.max_body_bytes,
    )
    .with_switch_hold(
        Duration::from_millis(config.ingress.switch_hold_ms),
        config.ingress.switch_hold_max_reqs,
        config.ingress.switch_hold_max_bytes,
    )
    .with_forwarded_proto(config.ingress.forwarded_policy())
    // MIG-9: typed upstream client-IP trust — same rebuild chain.
    .with_client_ip_and_identity_proxies(
        config.ingress.client_ip_policy(),
        config.ingress.identity_proxies.clone(),
    )
    // [geoip]: local MMDB fills `request.cf` geo/ASN fields the
    // verified upstream chain did not provide.
    .with_geoip(geoip.clone());
    // A request for a hostname whose tenant is still launching waits
    // for its route instead of failing at once with `host_starting`.
    ingress_state.set_cold_start_hold(of_host::ingress::ColdStartHoldParams {
        budget: Duration::from_millis(config.ingress.cold_start_hold_ms),
        max_reqs: config.ingress.switch_hold_max_reqs,
        max_bytes: config.ingress.switch_hold_max_bytes,
    });
    // A4: optional cross-pod Workers Cache tier. A configured-but-unreachable
    // upper tier stays local-only — fail open, never a fake HIT.
    if let Some(upper) = config.cache_upper.as_ref() {
        let url = std::env::var(&upper.url_env).unwrap_or_default();
        if url.trim().is_empty() {
            tracing::warn!(
                env = %upper.url_env,
                "cacheUpper configured but its env is empty; shared cache tier disabled"
            );
        } else {
            match of_host::wc_shared::RedisSharedTier::new(&url, upper.timeout_ms) {
                Ok(tier) => {
                    let _ = ingress_state
                        .cache_store()
                        .set_shared(std::sync::Arc::new(tier));
                    tracing::info!("workers cache shared tier configured (lazy connect)");
                }
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        "cacheUpper URL invalid; shared cache tier disabled"
                    );
                }
            }
        }
    }
    // WebSocket tunnel bounds (`[ingress.websocket]`, validated at load).
    let ws = config.ingress.websocket_limits();
    let ingress_state = ingress_state.with_ws_limits(
        ws.idle_timeout,
        ws.max_duration,
        ws.max_sessions,
        ws.max_sessions_per_tenant,
    );
    match &preview_routing {
        Some(routing) => ingress_state
            .set_preview_auth_file(routing.token_secret_file.clone(), routing.key.clone()),
        None => ingress_state.set_preview_auth(None),
    }
    ingress_state.set_container_runtime_dir(
        config
            .render
            .container_runtime_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(ingress::DEFAULT_CONTAINER_RUNTIME_DIR)),
    );
    if let Some(hub) = &log_hub {
        ingress_state.set_log_hub(hub.clone());
    }
    // `of dev` only: allow-listed unmatched-Host fallback to a
    // single-worker route table (`ingress.devCatchAll`, default off).
    if config.ingress.dev_catch_all {
        ingress_state.set_dev_catch_all(config.ingress.dev_allowed_hosts.clone());
        tracing::warn!(
            "ingress.devCatchAll enabled — allow-listed dev hosts route to the single dev worker"
        );
    }

    let status = of_host::status::new_status();
    // This host owns an ingress: readyz must not report a worker as
    // serving until the converge loop has published its routes.
    status.write().unwrap().published_routes = Some(Default::default());
    // MIG-10: probe the CA trust store tenant-egress TLS relies on
    // (workerd `trustBrowserCas` reads the system bundle). A missing or
    // empty bundle is logged as a structured ERROR and surfaced via
    // `of_host_egress_trust_store_ok` + host-status.json — it does NOT
    // block startup: inbound traffic never depends on the bundle and
    // refusing to serve would widen a degraded capability into a full
    // outage. The gauge keeps the regression alertable.
    {
        let ts = of_host::trust_store::check();
        of_host::trust_store::record(ts);
        if ts.ok() {
            tracing::info!(
                path = of_host::trust_store::CA_BUNDLE_PATH,
                "egress CA trust store present"
            );
        } else {
            tracing::error!(
                path = of_host::trust_store::CA_BUNDLE_PATH,
                reason = ts.code(),
                "egress CA trust store unavailable — tenant HTTPS fetch() will fail TLS verification (install ca-certificates in the runtime image)"
            );
        }
        let mut inner = status.write().unwrap();
        inner.egress_trust_store_ok = ts.ok();
        inner.do_placement_store = of_host::do_placement_store::capability_for_host(&config);
    }
    // Keep a retired tenant's agent available for the same worst-case
    // workerd drain budget used at host shutdown. Container cleanup inside
    // workerd otherwise loses its Docker API path before it can delete the
    // app/sidecar pair.
    let container_deprovision_grace = Duration::from_millis(config.supervisor.drain_timeout_ms)
        + Duration::from_millis(config.supervisor.wait_until_grace_ms)
        + Duration::from_millis(config.supervisor.kill_grace_ms)
        + Duration::from_secs(5);
    let container_provisioner = match (
        &config.render.container_agent_descriptor_dir,
        &config.render.container_agent_secret_dir,
    ) {
        (Some(descriptors), Some(secrets)) => {
            let provisioner = of_host::container_provision::ContainerProvisioner::new(
                descriptors.clone(),
                secrets.clone(),
            )
            .with_deprovision_grace(container_deprovision_grace);
            let provisioner = match &config.render.container_egress_interceptor_image {
                Some(image) => match provisioner.with_platform_image(image) {
                    Ok(provisioner) => provisioner,
                    Err(error) => {
                        tracing::error!(error = %error, "invalid container egress interceptor image");
                        return Err(ExitCode::from(2));
                    }
                },
                None => provisioner,
            };
            let provisioner = match do_pair.as_ref().map(|(_, manifest)| manifest.holder()) {
                Some(holder) => match provisioner.with_lease_holder(holder) {
                    Ok(provisioner) => provisioner,
                    Err(error) => {
                        tracing::error!(error = %error, "invalid placement holder identity");
                        return Err(ExitCode::from(2));
                    }
                },
                None => provisioner,
            };
            let provisioner = match (
                &config.render.container_registry_credentials_file,
                &config.render.container_agent_registry_credential_dir,
            ) {
                (Some(source), Some(runtime_dir)) => provisioner
                    .with_registry_credential_distribution(source.clone(), runtime_dir.clone()),
                _ => provisioner,
            };
            Some(provisioner)
        }
        _ => None,
    };
    let network_ingress = config
        .render
        .network_ingress_dir
        .clone()
        .map(|dir| of_host::network_ingress::NetworkIngress::new(dir, ingress_state.clone()));
    let route_wake = std::sync::Arc::new(tokio::sync::Notify::new());
    // Issue #411: an install fires this so withheld routes publish at
    // readiness, not on the next reload tick. Runtimes get it the
    // moment converge creates them — before their first launch is
    // enqueued — so a cold start that turns Ready inside that converge
    // pass still wakes the loop.
    host.set_route_wake(route_wake.clone());
    let ctx = ConvergeCtx {
        assignment_file: config.desired.assignment_file.as_deref(),
        container_provisioner,
        pod_id: config.desired.pod_id.as_deref(),
        status: status.clone(),
        // PREVIEW: host-owned suffix; never from the snapshot. Absent
        // (or a domain without a token secret) = preview URLs are
        // disabled (every preview host 404s).
        preview_domain: preview_routing.as_ref().map(|r| r.domain.clone()),
        network_ingress,
    };
    // T34f2/R1: startup-only orphan sweep — at this point the process
    // provably owns NO children, so a verified workerd whose owning
    // host is dead is definitively a crashed predecessor's leftover.
    // Never inside launch/apply paths: a live previous generation
    // matches the orphan shape and must keep serving through switches.
    of_host::supervisor::reap_orphaned_children(&config.work_dir);
    converge_once(
        &mut host,
        desired_source.as_ref(),
        &assembler,
        &ingress_state,
        &ctx,
        Duration::ZERO,
    );
    of_host::status::write_status_file(
        &config.work_dir,
        &ctx.status,
        &registry,
        config.render.quotas,
    );

    let listener = TcpListener::bind(&config.listen_addr).await.map_err(|e| {
        tracing::error!(error = %e, "ingress listen failed");
        ExitCode::from(2)
    })?;
    // T14/B1: control listener (/readyz + /healthz) — separate from
    // tenant ingress so a tenant hostname can never shadow it.
    if let Some(control) = &config.control_listen {
        let addr: std::net::SocketAddr = control.parse().map_err(|_| {
            tracing::error!("controlListen parse failed");
            ExitCode::from(2)
        })?;
        let control_listener = TcpListener::bind(addr).await.map_err(|e| {
            tracing::error!(error = %e, "control listen failed");
            ExitCode::from(2)
        })?;
        // MIG-11: control-plane dispatches (cron/queue/wfops) share the
        // ingress serialized-switch hold ceilings — same bounds, same
        // gate, same typed switching reject.
        let mut router = of_host::status::control_router(
            status.clone(),
            registry.clone(),
            of_host::supervisor::SwitchHoldParams {
                budget: Duration::from_millis(config.ingress.switch_hold_ms),
                max_reqs: config.ingress.switch_hold_max_reqs,
                max_bytes: config.ingress.switch_hold_max_bytes,
            },
        );
        // P3c-2: frozen-migration admin trigger — same loopback
        // control-listener trust model as /v1/cron/trigger, gated on
        // an object-store placement backend existing at all.
        if let Some(mig) = do_migrator {
            router = router.merge(of_host::do_migration::admin::router(
                of_host::do_migration::admin::AdminState {
                    migrator: mig,
                    registry: registry.clone(),
                    seen: std::sync::Arc::new(std::sync::Mutex::new(
                        std::collections::HashMap::new(),
                    )),
                },
            ));
        }
        // W6-r2: workflow-instance delete tombstones — reached ONLY
        // via the capnp `of-wfdel` external service (engine-internal
        // shim `of-wf-loopback-<workerId>`), never by tenant workers.
        // Physical unlink happens later at supervisor safe points.
        router = router.merge(of_host::wf_delete::router(
            of_host::wf_delete::WfDelState::new(registry.clone(), config.work_dir.join("wf-del")),
        ));
        if let Some(hub) = &log_hub {
            router = router.merge(of_host::logs::router(hub.clone()));
        }
        // Workers Cache purge (control-plane → cell). Mounted only when
        // the explicit env token exists; the control listener is already
        // loopback-only by config (fail closed otherwise).
        if let Ok(token) = std::env::var("OF_CACHE_PURGE_TOKEN") {
            if !token.is_empty() {
                router = router.merge(of_host::wc_admin::router(of_host::wc_admin::AdminState {
                    store: ingress_state.cache_store().clone(),
                    token: std::sync::Arc::from(token.as_str()),
                }));
            }
        }
        // Per-host traffic analytics collection (control-plane cell
        // collector → cell). Same fail-closed control-listener model,
        // with a distinct token so cache purge access does not imply
        // analytics access.
        if let Ok(token) = std::env::var("OF_TRAFFIC_ANALYTICS_TOKEN") {
            if !token.is_empty() {
                router = router.merge(of_host::traffic_admin::router(
                    of_host::traffic_admin::TrafficAdminState {
                        analytics: ingress_state.traffic(),
                        token: std::sync::Arc::from(token.as_str()),
                    },
                ));
            }
        }
        // Every route merged above (and any added later) requires the
        // bearer token from `<dir of desired.path>/control-token`,
        // except probes/metrics and the workerd-facing externals — see
        // `of_host::control_auth`. The file is created on first start
        // and reused afterwards; in-repo clients read the same file.
        let control_token = of_host::control_auth::load_or_ephemeral(
            &of_host::control_auth::token_path(&config.desired.path),
        );
        let router = of_host::control_auth::layer(router, &control_token);
        tokio::spawn(async move {
            let _ = axum::serve(control_listener, router).await;
        });
    }
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    // [geoip]: background refresh of the MMDB — bounded retries,
    // atomic install, exits on the shutdown watch like ingress.
    if let Some(geo) = geoip.clone() {
        let sync_cfg = config.geoip.sync_config(&config.work_dir);
        let geoip_shutdown = shutdown_tx.subscribe();
        tokio::spawn(async move {
            of_host::geoip::sync::run(sync_cfg, geo, geoip_shutdown).await;
        });
    }
    // [analyticsEngine]: spool→Parquet flush — exits on the shutdown
    // watch (one final flush before exit).
    if let Some(svc) = ae_service.clone() {
        svc.spawn_flush(shutdown_tx.subscribe());
        // [analyticsEngine]: immutable parquet parts upload to the object store
        // under the byte-identical key layout -- durability (pod-local disk loss
        // no longer loses accepted events) and the shared-copy prerequisite for
        // the SQL query path. Only when an object store backend is configured
        // (the placement store is the cell's one store, namespace `ae/`).
        if let Some((store, _)) = &do_pair {
            let sync = of_host::ae_sync::AeSync::new(store.clone(), &config.work_dir.join("ae"));
            tokio::spawn(sync.run(shutdown_tx.subscribe()));
        }
        // [analyticsEngine] retention: expired day partitions are swept
        // locally AND from the store mirror (same window). Local runs
        // even without an object store — unsynced data is still bounded.
        {
            let store = do_pair.as_ref().map(|(s, _)| s.clone());
            let ae_root = config.work_dir.join("ae");
            let retention_days = config.analytics_engine.retention_days();
            tokio::spawn(of_host::ae_retention::run(
                store,
                ae_root,
                retention_days,
                shutdown_tx.subscribe(),
            ));
        }
    }
    let ingress_task = {
        let ingress_state = ingress_state.clone();
        let serve_limits = config.ingress.serve_limits();
        tokio::spawn(ingress::serve_with_limits(
            listener,
            ingress_state,
            async move {
                let mut rx = shutdown_rx;
                let _ = rx.changed().await;
            },
            serve_limits,
        ))
    };

    // Reload + converge loop.
    let reload_ms = config.desired.reload_ms.max(100);
    let drain_timeout = Duration::from_millis(config.supervisor.drain_timeout_ms);
    let kill_grace = Duration::from_millis(config.supervisor.kill_grace_ms);
    // MIG-12: post-idle waitUntil grace — part of the per-generation
    // SIGTERM budget, so the process-level deadline covers it.
    let wait_until_grace = Duration::from_millis(config.supervisor.wait_until_grace_ms);
    let desired_source2 = desired_source.clone();
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| ExitCode::from(2))?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|_| ExitCode::from(2))?;
    let mut ticks = tokio::time::interval(Duration::from_millis(reload_ms));
    loop {
        tokio::select! {
            _ = ticks.tick() => {
                let tick_at = std::time::Instant::now();
                if let Err(e) = desired_source2.reload().await {
                    tracing::warn!(error = %e, "snapshot reload failed; keeping previous");
                }
                let reload_elapsed = tick_at.elapsed();
                converge_once(&mut host, desired_source2.as_ref(), &assembler, &ingress_state, &ctx, reload_elapsed);
                host.reap_finished();
                // T25/M2: snapshot the live tenant states to
                // <workDir>/host-status.json so `of status` can see
                // supervisor state, last failure reasons and circuit
                // state without reaching the control listener.
                of_host::status::write_status_file(
                    &config.work_dir,
                    &ctx.status,
                    &registry,
                    config.render.quotas,
                );
            }
            // Issue #411: a generation installed between ticks may have
            // made routes the converger held back publishable. Republish
            // now (no snapshot reload — this is the same desired) instead
            // of leaving them withheld until the next tick.
            _ = route_wake.notified() => {
                converge_once(&mut host, desired_source2.as_ref(), &assembler, &ingress_state, &ctx, Duration::ZERO);
            }
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
        }
    }

    tracing::info!("shutdown: draining tenants and ingress");
    let _ = shutdown_tx.send(true);
    // Tenant shutdown and ingress drain run CONCURRENTLY, each under
    // its own budget: a slow ingress drain (long-lived/stalled
    // connections) must not subtract from the per-tenant drain budget
    // sized to need all of it, and a timeout in either arm is a
    // shutdown failure — logged and reflected in the exit code —
    // never silently discarded while exiting 0 with workerd children
    // possibly never signalled.
    let tenant_budget = drain_timeout + wait_until_grace + kill_grace;
    // Fixed margin for ingress in-flight requests draining in parallel.
    let margin = Duration::from_secs(5);
    // ...and a tenant margin that scales with the abort-and-join
    // tail inside shutdown_all: every tenant still wedged when the
    // shared deadline passes costs up to 500 ms there, so a fixed
    // margin would cancel shutdown_all mid-sequence (some tenants
    // never signalled) once more than a handful are wedged.
    let tenant_margin = margin.saturating_add(
        Duration::from_millis(500)
            .saturating_mul(u32::try_from(host.supervisor_count()).unwrap_or(u32::MAX)),
    );
    let (tenant_result, ingress_result) = tokio::join!(
        tokio::time::timeout(tenant_margin + tenant_budget, async {
            host.shutdown_all(tenant_budget).await;
        }),
        tokio::time::timeout(margin + tenant_budget, ingress_task),
    );
    let mut shutdown_failed = false;
    if tenant_result.is_err() {
        shutdown_failed = true;
        tracing::error!(
            budget_secs = (tenant_margin + tenant_budget).as_secs(),
            "tenant shutdown exceeded its budget; some tenants may not have stopped cleanly"
        );
    }
    match ingress_result {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(e))) => {
            shutdown_failed = true;
            tracing::error!(error = %e, "ingress serve failed during shutdown");
        }
        Ok(Err(e)) => {
            shutdown_failed = true;
            tracing::error!(error = %e, "ingress task failed during shutdown");
        }
        Err(_) => {
            shutdown_failed = true;
            tracing::error!(
                budget_secs = (margin + tenant_budget).as_secs(),
                "ingress drain exceeded its budget; in-flight requests may not have finished"
            );
        }
    }
    if shutdown_failed {
        return Err(ExitCode::from(1));
    }
    tracing::info!("of-host stopped");
    Ok(())
}

/// Convergence context for the T14/B1 assignment contract — when
/// `assignment` is configured the pod runs ONLY the workers named for
/// its pod_id; a missing/stale/mismatched assignment blocks
/// convergence (fail closed, old generations keep serving).
struct ConvergeCtx<'a> {
    assignment_file: Option<&'a std::path::Path>,
    container_provisioner: Option<of_host::container_provision::ContainerProvisioner>,
    pod_id: Option<&'a str>,
    status: of_host::status::HostStatus,
    /// `[preview] domain` (normalized). `None` = preview serving off:
    /// no preview hostname resolves at all.
    preview_domain: Option<String>,
    /// Container -> Worker per-network sockets (`render.networkIngressDir`).
    network_ingress: Option<of_host::network_ingress::NetworkIngress>,
}

/// Reload-visible convergence: verified snapshot → supervisor specs +
/// atomic route-table swap.
fn converge_once(
    host: &mut SupervisorHost,
    source: &dyn DesiredSource,
    assembler: &Arc<dyn of_host::supervisor::TenantAssembler>,
    ingress_state: &Arc<IngressState>,
    ctx: &ConvergeCtx,
    reload_elapsed: Duration,
) {
    match source.snapshot() {
        Ok(desired) => {
            // T14/B1: adoption gate — the verified snapshot must pair
            // with a valid assignment before any tenant spec is built.
            let (effective, assigned, blocked) = match ctx.assignment_file {
                Some(path) => {
                    let digest = source.payload_digest().unwrap_or_default();
                    match of_host::assignment::adopt(
                        path,
                        ctx.pod_id.unwrap_or(""),
                        &desired,
                        &digest,
                    ) {
                        Ok((filtered, assigned)) => (filtered, assigned, None),
                        Err(e) => {
                            tracing::warn!(
                                reason = of_host::status::assignment_reason(e).as_str(),
                                "assignment rejected — keeping previous generation"
                            );
                            (
                                (*desired).clone(),
                                Vec::new(),
                                Some(of_host::status::assignment_reason(e)),
                            )
                        }
                    }
                }
                // No assignment mode: every (tenant, worker) pair in the
                // verified snapshot is this pod's responsibility —
                // otherwise readyz would be vacuously true (T15/R3).
                None => (
                    (*desired).clone(),
                    desired
                        .tenants
                        .iter()
                        .flat_map(|t| {
                            t.workers
                                .iter()
                                .map(|w| (t.tenant_id.clone(), w.worker_id.clone()))
                        })
                        .collect(),
                    None,
                ),
            };
            // T15/R2: a rejected adoption reports ONLY the blocked
            // reason — `revision`/`assigned` keep the last adopted
            // values so readyz never claims the new revision as loaded.
            if let Some(b) = blocked {
                let mut st = ctx.status.write().unwrap_or_else(|e| e.into_inner());
                st.blocked_reason = Some(b);
                return; // fail closed — previous generation keeps serving
            }
            // Container agents are part of the tenant data plane. Reconcile
            // their signed digest authority before adopting the snapshot; an
            // error keeps the previous generation instead of rendering a
            // worker whose containers would start without enforcement.
            if let Some(provisioner) = &ctx.container_provisioner {
                match provisioner.reconcile(&effective) {
                    Ok(report) => {
                        // A tenant whose signed container declaration cannot
                        // be trusted keeps its previous descriptor and does
                        // not stop the other tenants from adopting this
                        // snapshot. Host-local failures still block adoption.
                        for (tenant, error) in report
                            .rejected
                            .iter()
                            .take(of_host::container_provision::MAX_REPORTED_REJECTED_TENANTS)
                        {
                            tracing::warn!(
                                tenant = %tenant,
                                error = %error,
                                "container agent provisioning rejected tenant"
                            );
                        }
                        if report.rejected.len()
                            > of_host::container_provision::MAX_REPORTED_REJECTED_TENANTS
                        {
                            tracing::warn!(
                                rejected = report.rejected.len(),
                                reported =
                                    of_host::container_provision::MAX_REPORTED_REJECTED_TENANTS,
                                "additional container agent tenant rejections omitted"
                            );
                        }
                    }
                    Err(error) => {
                        tracing::warn!(error = %error, "container agent provisioning failed");
                        let mut st = ctx.status.write().unwrap_or_else(|e| e.into_inner());
                        st.blocked_reason = Some("container-provisioning-failed".to_string());
                        return;
                    }
                }
            }
            // Converge BEFORE publishing the adopted revision: per-tenant
            // expected digests are updated synchronously inside converge,
            // so status.assigned never outruns the supervisor (T15/R2).
            let converge_at = std::time::Instant::now();
            // Issue #411: runtimes this converge creates get the
            // route-republish wake inside it (`set_route_wake`).
            let outcome = host.converge(&effective, assembler);
            let converge_elapsed = converge_at.elapsed();
            {
                let mut st = ctx.status.write().unwrap_or_else(|e| e.into_inner());
                st.revision = Some(desired.revision);
                st.payload_digest = source.payload_digest();
                st.assigned = assigned;
                st.blocked_reason = None;
            }
            if !outcome.applied.is_empty()
                || !outcome.removed.is_empty()
                || !outcome.failed.is_empty()
            {
                tracing::info!(
                    applied = outcome.applied.len(),
                    removed = outcome.removed.len(),
                    failed = outcome.failed.len(),
                    reload_ms = reload_elapsed.as_millis() as u64,
                    converge_ms = converge_elapsed.as_millis() as u64,
                    "converged"
                );
            }
            // Worker routes follow this pod's assignment; container routes
            // come from the full verified snapshot (container-only tenants
            // are never in an assignment) — see `RouteTable::from_snapshot`.
            // Issue #411: a tenant's new routes go live only after the
            // generation serving them is ready; until then (and after a
            // latched SwitchFailed) the previously published table stays,
            // so traffic can never reach the old generation on a new
            // hostname or 404 a route the old generation still serves.
            //
            // Each tenant's readiness is decided ONCE for this pass: the
            // same answer gates its hostnames, its catch-all and the
            // readyz route gate below, even if an actor installs a
            // generation mid-publish (the route wake then republishes).
            let routes_ready: std::collections::BTreeMap<String, bool> = effective
                .tenants
                .iter()
                .map(|t| (t.tenant_id.clone(), host.routes_ready(&t.tenant_id)))
                .collect();
            ingress_state.publish_converged_routes(
                &effective,
                &desired,
                ctx.preview_domain.as_deref(),
                |tenant_id| routes_ready.get(tenant_id).copied().unwrap_or(false),
            );
            // Record what is now live, AFTER the swap: readyz counts a
            // worker as serving only once its tenant's routes for the
            // expected spec are published, so `of dev`'s ready line and
            // the controller's EndpointSlice never outrun the ingress.
            // The expected digest is stable here — only converge (this
            // thread) changes it. A tenant whose routes were withheld this
            // pass keeps its previous entry: the ingress still serves the
            // table published for that older spec, and readyz uses the
            // entry's presence to tell a switch (pod stays ready) from a
            // cold start whose routes were never published (pod pending).
            let registry = host.registry();
            let mut st = ctx.status.write().unwrap_or_else(|e| e.into_inner());
            let previous = st.published_routes.take().unwrap_or_default();
            let published = routes_ready
                .iter()
                .filter_map(|(tenant_id, ready)| {
                    let digest = if *ready {
                        registry.get(tenant_id)?.expected_digest()?
                    } else {
                        previous.get(tenant_id)?.clone()
                    };
                    Some((tenant_id.clone(), digest))
                })
                .collect();
            st.published_routes = Some(published);
            drop(st);
            if let Some(network_ingress) = &ctx.network_ingress {
                network_ingress.apply(of_host::network_ingress::NetworkRoutes::from_desired(
                    &effective,
                ));
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "no usable snapshot; keeping previous routes");
        }
    }
}

/// P3c-2: construct the placement impl from `[placement]`.
/// Returns the placement trait object plus the object store itself
/// (shared by the DO snapshot/restore paths — one store, one
/// namespace family `do/`).
fn build_placement(
    config: &of_host::config::HostConfig,
) -> Result<
    (
        std::sync::Arc<dyn of_host::do_placement::DoPlacement>,
        Option<(
            std::sync::Arc<dyn of_objstore::ObjectStore>,
            std::sync::Arc<of_host::do_placement_store::ManifestDoPlacement>,
        )>,
    ),
    String,
> {
    use std::sync::Arc;
    let Some(p) = &config.placement else {
        return Ok((Arc::new(of_host::do_placement::LocalPlacement), None));
    };
    match p.backend.as_str() {
        "none" | "local" => Ok((Arc::new(of_host::do_placement::LocalPlacement), None)),
        "fs" | "s3" => {
            let store: Arc<dyn of_objstore::ObjectStore> = match p.backend.as_str() {
                "fs" => {
                    let fs = p.fs.as_ref().ok_or("placement.fs missing")?;
                    match of_objstore::FsStore::new(fs.root.clone()) {
                        Ok(s) => {
                            tracing::info!(root = %fs.root.display(), "placement backend = fs");
                            Arc::new(s)
                        }
                        Err(e) => return Err(format!("placement fs store init: {e}")),
                    }
                }
                "s3" => {
                    let s3 = p.s3.as_ref().ok_or("placement.s3 missing")?;
                    let access = of_sql::service::load_secret_0600(
                        &s3.access_key_file,
                        of_securefs::SecretPurpose::Credential,
                    )
                    .map_err(|e| format!("placement s3 access key file: {e}"))?;
                    let secret = of_sql::service::load_secret_0600(
                        &s3.secret_key_file,
                        of_securefs::SecretPurpose::Credential,
                    )
                    .map_err(|e| format!("placement s3 secret key file: {e}"))?;
                    let cfg = of_objstore::S3StoreConfig {
                        endpoint: s3.endpoint.clone(),
                        region: s3.region.clone(),
                        bucket: s3.bucket.clone(),
                        access_key: String::from_utf8_lossy(&access).trim().to_string(),
                        secret_key: of_objstore::sigv4::SecretString::new(
                            String::from_utf8_lossy(&secret).trim().to_string(),
                        ),
                        timeout: std::time::Duration::from_millis(s3.timeout_ms),
                        conditional_writes: s3.conditional_writes,
                        retries: 2,
                        prefix: s3.prefix.clone(),
                    };
                    match of_objstore::S3Store::new(cfg) {
                        Ok(s) => {
                            tracing::info!(
                                endpoint = %s3.endpoint,
                                bucket = %s3.bucket,
                                "placement backend = s3"
                            );
                            Arc::new(s)
                        }
                        Err(e) => return Err(format!("placement s3 store init: {e}")),
                    }
                }
                _ => unreachable!("matched above"),
            };
            // MIG-10: startup self-check — conditional write + read +
            // delete on a placement-namespaced probe key, retried
            // through the SHARED bounded primitive
            // (`of-objstore::self_check`, the same one of-sql's
            // MIG-9 persistence check uses — not a copy). Real-cluster
            // evidence 2026-11-17: a transient pod-network/TLS stall
            // (3-6 s handshake) crashed the single 5 s attempt and
            // CrashLooped the pod 6× before recovering.
            //   - only `Unavailable{retryable:true}` retries (transient
            //     network/5xx/timeout); 401/403/authz and every other
            //     error fails closed IMMEDIATELY — a misconfig never
            //     heals inside the budget;
            //   - budget/backoff come from `[placement] selfCheck*`
            //     (default 60 s, same fields of-sql exposes — the
            //     placement table reuses PersistenceConfig);
            //   - the per-request timeout is `placement.s3.timeoutMs`
            //     (store-level, already configurable — not a hardcoded
            //     5 s);
            //   - while retrying no listener is bound → readyz stays
            //     not-ready by construction; the startupProbe (70 ×
            //     10 s = 700 s) covers the budget so liveness never
            //     kills the pod mid-check;
            //   - logged errors pass sanitize_self_check_error so a
            //     backend URL (path/query) never reaches logs.
            let retry = of_objstore::self_check::SelfCheckRetry {
                budget: std::time::Duration::from_millis(p.self_check_budget_ms),
                initial_backoff: std::time::Duration::from_millis(p.self_check_initial_backoff_ms),
                max_backoff: std::time::Duration::from_millis(p.self_check_max_backoff_ms),
            };
            of_host::placement_self_check::run(
                &store,
                &retry,
                |attempt, elapsed, next_backoff, e| {
                    tracing::warn!(
                        attempt,
                        elapsed_ms = elapsed.as_millis() as u64,
                        next_backoff_ms = next_backoff.as_millis() as u64,
                        error = %of_objstore::self_check::sanitize_self_check_error(
                            &e.to_string()
                        ),
                        "placement self-check retryable failure, backing off"
                    );
                },
            )
            .map_err(|e| {
                format!(
                    "placement self-check: {}",
                    of_objstore::self_check::sanitize_self_check_error(&e.to_string())
                )
            })?;
            let holder = std::env::var("HOSTNAME").unwrap_or_else(|_| "of-host".into());
            let holder = format!(
                "{}:{}:{}:{:x}",
                config.cell_id,
                holder,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            );
            let manifest =
                std::sync::Arc::new(of_host::do_placement_store::ManifestDoPlacement::new(
                    store.clone(),
                    holder,
                    p.lease_ms,
                    p.clock_skew_margin_ms,
                ));
            Ok((manifest.clone(), Some((store, manifest))))
        }
        other => Err(format!("placement.backend {other}")),
    }
}
