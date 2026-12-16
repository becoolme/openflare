//! `cell-controller` binary — wires the orchestrator over HTTP.
//!
//! Config (TOML):
//! ```toml
//! cell_id = "cluster-abc"
//! control_plane_url = "http://openflare-control.internal"
//! token_file = "/var/run/secrets/of/cell-token"
//! health_listen = "0.0.0.0:9090"
//! poll_interval_secs = 10
//! # cron_holder omitted: defaults to a unique per-process identity
//! # (POD_NAME/HOSTNAME from the Downward API + pid + start time).
//! # Never set one shared literal across replicas — with replicas > 1
//! # and a [cron_lease], the legacy "cell-controller" value is rejected.
//! fence_file = "/var/lib/openflare-cell/revision-fence.json"
//! # allow_insecure_http = true   # local/test ONLY — production must use https
//! [[trusted_keys]]
//! keyId = "..."
//! publicKey = "..."
//! ```
//!
//! The token file carries the scoped cluster ingest token
//! (`of.cell-controller` scope — `deriveClusterEventIngestScopedToken`).
//! Production pod transport + k8s Lease are unverified here -- the binary uses
//! `UnavailablePodChannel` (fails loud → PARTIAL, never fake APPLIED) and
//! a single-replica lease with a durable fencing epoch.

use cell_controller::controller::ReconcileOutcome;
use cell_controller::cron::CronRunner;
use cell_controller::health;
use chrono::Utc;

/// Default config location. Deployments that predate the rename keep working:
/// the legacy `/etc/vibeploy/...` file is used only when the new one is absent.
fn default_config_path() -> String {
    const CURRENT: &str = "/etc/openflare/cell-controller.toml";
    const LEGACY: &str = "/etc/vibeploy/cell-controller.toml";
    if !std::path::Path::new(CURRENT).exists() && std::path::Path::new(LEGACY).exists() {
        return LEGACY.into();
    }
    CURRENT.into()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .json()
        .init();

    let config_path = std::env::args().nth(1).unwrap_or_else(default_config_path);
    // All construction goes through `prod::` — the SAME path tests
    // exercise (T13/H1); nothing here may re-wire deps by hand.
    let config = cell_controller::prod::load_config(&config_path).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(2);
    });
    let (source, ack) = cell_controller::prod::http_deps(&config).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(2);
    });
    // T14/B1: `[[pods]]` config → FileEnvelopePodChannel; absent →
    // Unavailable channel (fails loud → PARTIAL, never fake APPLIED).
    let channel = cell_controller::prod::pod_channel(&config).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(2);
    });
    // DO failover: operator pod exclusion persisted in the cell state dir
    // (fence_file's parent, else cron_state_dir). The live pod set seen by
    // assignment, delivery and probes is `pods()` minus the excluded set.
    // A corrupt exclusion file refuses to start (fail closed).
    let exclusion_path = config
        .fence_file
        .as_ref()
        .and_then(|f| std::path::Path::new(f).parent().map(|d| d.to_path_buf()))
        .or_else(|| config.cron_state_dir.clone())
        .map(|d| cell_controller::pod_exclusion::exclusion_path(&d));
    if exclusion_path.is_none() {
        tracing::warn!("no cell state dir — pod exclusions are in-memory only (lost on restart)");
    }
    let pod_exclusions = std::sync::Arc::new(
        cell_controller::pod_exclusion::PodExclusions::open(exclusion_path).unwrap_or_else(|e| {
            eprintln!("pod exclusion state unreadable — refusing to start: {e}");
            std::process::exit(2);
        }),
    );
    let configured_pod_ids: Vec<String> = config.pods.iter().map(|p| p.id.clone()).collect();
    let pod_exclusion_exec = if configured_pod_ids.is_empty() {
        None
    } else {
        Some(cell_controller::pod_exclusion::PodExclusionExecutor::new(
            pod_exclusions.clone(),
            configured_pod_ids,
        ))
    };
    // DO failover stage 3: opt-in automatic exclusion. The loop probes the
    // RAW channel (so excluded pods can be judged for recovery) and drives
    // the same exclusion set as the operator ops.
    if let Some(auto_cfg) = config.pod_auto_failover.clone().filter(|c| c.enabled) {
        if let Err(e) = auto_cfg.validate() {
            eprintln!("{e}");
            std::process::exit(2);
        }
        if config.pods.len() < 2 {
            tracing::warn!("pod auto-failover needs at least 2 [[pods]] — not started");
        } else {
            let raw = channel.clone();
            let ex = pod_exclusions.clone();
            let probe = auto_cfg.probe_interval();
            tracing::warn!(
                failure_threshold = auto_cfg.failure_threshold,
                recovery_threshold = auto_cfg.recovery_threshold,
                cooldown_secs = auto_cfg.cooldown_secs,
                max_excluded = auto_cfg.max_excluded,
                "pod automatic failover enabled"
            );
            tokio::spawn(async move {
                let mut auto = cell_controller::pod_auto::PodAutoFailover::new(auto_cfg);
                let mut tick = tokio::time::interval(probe);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tick.tick().await;
                    for event in auto.tick(&*raw, &ex, std::time::Instant::now()).await {
                        tracing::warn!(?event, "pod auto-failover");
                    }
                }
            });
        }
    }
    let channel: std::sync::Arc<dyn cell_controller::pod::PodChannel> = std::sync::Arc::new(
        cell_controller::pod_exclusion::ExcludingPodChannel::new(channel, pod_exclusions.clone()),
    );
    // T21: cron capability is decided by cron_deps (pods + replicas);
    // assets capability is reported statically — the T21 host/provider
    // binaries implement the asset fetch contract.
    let (cron_log, cron_invoker, cron_lease, cron_lease_ttl, cron_capability) =
        cell_controller::prod::cron_deps(&config).unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(2);
        });
    // Manual CRON_RUN execution must share the automatic cron lease —
    // same holder/epoch authority — while living in the faster cell-ops
    // task. Clone the trait-object handle before CronRunner consumes it.
    let cronrun_lease = cron_lease.clone();
    // T35: `d1` only when `[d1sql]` configured — ops executor below.
    let d1_capability = config.d1sql.is_some();
    // RV-R70: `storagePurge` claims a WIRED executor, not merely a
    // config section — a present-but-broken `[storage_purge]` must
    // never advertise the bit (fail closed: ops would sit PENDING
    // forever since the kind never expires).
    let storage_purge_exec = match &config.storage_purge {
        Some(cfg) => {
            match cell_controller::storagepurge::StoragePurgeExecutor::connect(cfg).await {
                Ok(e) => Some(std::sync::Arc::new(e)),
                Err(e) => {
                    tracing::error!(%e, "storage_purge executor init failed — capability off");
                    None
                }
            }
        }
        None => None,
    };
    // CACHE_PURGE: fan-out executor over the `[[pods]]` loopback
    // bases — same wired-not-just-configured rule as storage_purge:
    // a present-but-broken `[cache_purge]` (missing token, non-loopback
    // base) must never advertise the bit.
    let cache_purge_exec = match &config.cache_purge {
        Some(cfg) => {
            let pod_bases: Vec<(String, String)> = config
                .pods
                .iter()
                .map(|p| (p.id.clone(), p.readyz.clone()))
                .collect();
            match cell_controller::cachepurge::CachePurgeExecutor::connect(cfg, &pod_bases) {
                Ok(e) => Some(std::sync::Arc::new(e)),
                Err(e) => {
                    tracing::error!(%e, "cache_purge executor init failed — capability off");
                    None
                }
            }
        }
        None => None,
    };
    // BROWSER_RUN: control-plane quick-action bridge through tenant ingress.
    // The bit is separate from `browser`: serving tenant CDP bindings does
    // not imply this cell accepts control-plane-initiated execution. One
    // loopback ingress base can name exactly one co-located host pod; on a
    // multi-pod cell there is no honest rendezvous target, so the capability
    // stays off rather than guessing (fail closed).
    let browser_run_exec = match &config.browser_run {
        Some(cfg) if config.pods.len() == 1 => {
            let pod = &config.pods[0];
            match cell_controller::browserops::BrowserRunExecutor::connect(cfg, &pod.id) {
                Ok(mut e) => {
                    // The artifact side channel uses the same scoped cell token as
                    // desired/op pull. If it cannot be constructed the executor still
                    // serves inline results and truthfully fails oversized ones.
                    if let Ok(token) = std::fs::read_to_string(&config.token_file) {
                        match cell_controller::browserops::HttpBrowserRunArtifactSink::new(
                            &config.control_plane_url,
                            &config.cell_id,
                            token.trim().to_string(),
                            std::time::Duration::from_secs(30),
                        ) {
                            Ok(sink) => {
                                e = e.with_artifact_sink(std::sync::Arc::new(sink));
                            }
                            Err(error) => {
                                tracing::error!(%error, "browser artifact sink init failed")
                            }
                        }
                    }
                    Some(std::sync::Arc::new(
                        e.with_exclusions(pod_exclusions.clone()).with_lease(
                            cron_lease.clone(),
                            config.cron_holder.clone(),
                            cron_lease_ttl,
                        ),
                    ))
                }
                Err(e) => {
                    tracing::error!(%e, "browser_run executor init failed — capability off");
                    None
                }
            }
        }
        Some(_) => {
            tracing::error!(
                pods = config.pods.len(),
                "browser_run requires exactly one [[pods]] entry — capability off"
            );
            None
        }
        None => None,
    };
    // D1 transfer artifact channel — deterministic construction from the
    // same control-plane URL/cell/token the op channel uses. Only the
    // generic-channel d1 executor carries it; EXPORT/IMPORT never ride the
    // legacy plane_d1_ops table.
    let d1_transfer_plane: Option<std::sync::Arc<cell_controller::d1ops::D1TransferPlane>> =
        if d1_capability {
            let token = std::fs::read_to_string(&config.token_file)
                .expect("token_file unreadable")
                .trim()
                .to_string();
            match cell_controller::d1ops::D1TransferPlane::new(
                &config.control_plane_url,
                &config.cell_id,
                token,
                std::time::Duration::from_secs(300),
            ) {
                Ok(p) => Some(std::sync::Arc::new(p)),
                Err(e) => {
                    tracing::error!(%e, "d1 transfer plane init failed — d1Transfer disabled");
                    None
                }
            }
        } else {
            None
        };
    // Container volume backups: opt-in per cell (`[standalone]
    // volume_backup = true`) because the runner must ship the backup half.
    // The capability is the executor actually built (fail closed).
    let volume_backup_exec: Option<
        std::sync::Arc<cell_controller::volume_backup::VolumeBackupExecutor>,
    > = match config.standalone.as_ref().filter(|s| s.volume_backup) {
        Some(standalone) => {
            let token = std::fs::read_to_string(&config.token_file)
                .expect("token_file unreadable")
                .trim()
                .to_string();
            cell_controller::volume_backup::BackupPlane::new(
                &config.control_plane_url,
                &config.cell_id,
                token,
                std::time::Duration::from_secs(30),
                std::time::Duration::from_secs(30 * 60),
            )
            .and_then(|plane| {
                cell_controller::volume_backup::VolumeBackupExecutor::new(
                    &standalone.dir,
                    std::sync::Arc::new(plane),
                )
            })
            .map(std::sync::Arc::new)
            .map_err(|e| tracing::error!(%e, "volume backup executor init failed — capability off"))
            .ok()
        }
        None => None,
    };
    if let Some(exec) = &volume_backup_exec {
        if !exec.runner_ready() {
            tracing::warn!(
                "volume backups enabled but the runner has not advertised support yet; ops wait for it"
            );
        }
    }
    // Container volume restores: a separate destructive-action opt-in. The
    // controller downloads and digest-checks the object, while the co-located
    // runner owns decryption, staging and apply. Unlike backups the ACK bit
    // additionally waits for the runner marker; the reconcile loop refreshes
    // it because either process can start first.
    let volume_restore_exec: Option<
        std::sync::Arc<cell_controller::volume_restore::VolumeRestoreExecutor>,
    > = match config.standalone.as_ref().filter(|s| s.volume_restore) {
        Some(standalone) => {
            let token = std::fs::read_to_string(&config.token_file)
                .expect("token_file unreadable")
                .trim()
                .to_string();
            cell_controller::volume_restore::RestorePlane::new(
                &config.control_plane_url,
                &config.cell_id,
                token,
                std::time::Duration::from_secs(30),
                std::time::Duration::from_secs(6 * 3600),
            )
            .and_then(|plane| {
                cell_controller::volume_restore::VolumeRestoreExecutor::new(
                    &standalone.dir,
                    std::sync::Arc::new(plane),
                )
            })
            .map(std::sync::Arc::new)
            .map_err(|e| tracing::error!(%e, "volume restore executor init failed — capability off"))
            .ok()
        }
        None => None,
    };
    if let Some(exec) = &volume_restore_exec {
        if !exec.runner_ready() {
            tracing::warn!(
                "volume restores enabled but the runner has not advertised support yet; capability stays off"
            );
        }
    }
    // Mediated read-only container exec: opt-in per cell because the runner
    // must advertise the fixed-template command support. No plane network
    // channel is needed — the bounded result rides the normal cell-op ack.
    let container_exec_exec: Option<
        std::sync::Arc<cell_controller::container_exec::ContainerExecExecutor>,
    > = config
        .standalone
        .as_ref()
        .filter(|s| s.exec)
        .map(|standalone| {
            std::sync::Arc::new(cell_controller::container_exec::ContainerExecExecutor::new(
                &standalone.dir,
            ))
        });
    if let Some(exec) = &container_exec_exec {
        if !exec.runner_ready() {
            tracing::warn!(
                "container exec enabled but the runner has not advertised support yet; ops wait for it"
            );
        }
    }
    let capabilities = cell_controller::ack::AckCapabilities {
        cron: cron_capability,
        assets: true,
        d1: d1_capability,
        // T37b: queue dispatcher shares the `[d1sql]` of-sql authority;
        // deps construction below fails closed (exit 2) when present-but-
        // broken, so `d1sql.is_some()` ⇔ dispatcher runs.
        queue: d1_capability,
        queue_http_pull: d1_capability,
        queue_http_dlq: d1_capability,
        // W2: workflow render support ships with of-config/of-local —
        // unconditionally on for this binary generation.
        workflows: true,
        // W3: wfops executor requires `[[pods]]` loopback bases (the
        // op path posts to the pod's of-host `/v1/wfops`). No pods ⇒
        // ops can never be delivered ⇒ report not-capable (fail closed).
        workflows_ops: !config.pods.is_empty(),
        // W4: D1 ops ride the generic `/of/cell-ops` channel when the
        // data plane is wired — the cell-ops pull loop below runs
        // whenever `[d1sql]` OR pods are configured, so claiming this
        // bit only requires d1sql. Absent ⇒ the control plane keeps
        // writing to the legacy `of_d1_ops` table (fail closed).
        d1_cell_ops: d1_capability,
        // EXPORT/IMPORT need both the of-sql transfer endpoints (same
        // `[d1sql]` generation) and the wired artifact channel.
        d1_transfer: d1_capability && d1_transfer_plane.is_some(),
        // W7: `service_worker_id` render ships with this generation —
        // unconditionally on; pre-W7 cells keep `deny_unknown_fields`
        // rejecting the field, and the control plane gates on this bit.
        workflows_cross_worker: true,
        storage_purge: storage_purge_exec.is_some(),
        cache_purge: cache_purge_exec.is_some(),
        vectorize_purge: storage_purge_exec
            .as_ref()
            .is_some_and(|e| e.has_vectorize()),
        // KV bindings are admitted only when a KV backend was actually built.
        kv: storage_purge_exec.as_ref().is_some_and(|e| e.has_kv()),
        // R2 object data ops: only when an R2 backend was actually built.
        r2: storage_purge_exec.as_ref().is_some_and(|e| e.has_r2()),
        // Named service entrypoints render with this generation --
        // unconditionally on (same reasoning as `workflows_cross_worker`).
        service_entrypoint: true,
        // Service `props` and queue-level `deliveryDelaySeconds` render with
        // this generation; the control plane gates the optional wire fields
        // on these bits so an older cell never rejects the whole snapshot.
        service_props: true,
        queue_delivery_delay: true,
        // `workerLoader` bindings render with this generation (the
        // workerd pin carries the fork's `maxWorkers` field) --
        // unconditionally on.
        worker_loader: true,
        // Per-worker quotas: the workerd pin carries the fork's `limits`
        // (cpuMs/memoryMb/subRequests) and this of-host generation
        // renders it. Opt-in (`quotas = true` in the controller config)
        // so the ACK key is off the wire until the control plane's
        // strict schema knows it; until then declared quota overrides
        // are refused by the control plane (409, fail closed).
        quotas: config.quotas,
        // Outbound-connection limits ride the same operator opt-in: this
        // cell generation's pinned workerd renders and enforces
        // `limits.outboundConnections` whenever quota rendering is on. An
        // older quotas-capable cell never carries this key, which is how
        // the control plane tells the two fork generations apart.
        quotas_outbound_connections: config.quotas,
        // `analyticsEngine` bindings render AND of-host's AeService
        // ships in this release -- unconditionally on (same reasoning
        // as `worker_loader`).
        analytics_engine: true,
        // `{"type":"unsafeEval"}` bindings (unsafe_eval) render ships
        // with this generation -- unconditionally on.
        unsafe_eval: true,
        // Workers Cache serving (`cache` worker field) renders with
        // this generation -- unconditionally on (same reasoning).
        cache: true,
        // Container-enabled DO declarations render only when the operator
        // explicitly provisions/enables the per-tenant agent runtime.
        containers: config.containers,
        // Container instance ceilings ship in the same runtime generation as
        // descriptor schema v3, but remain bounded by the same operator opt-in:
        // without the provisioned agent path there is no enforcement point.
        container_instance_types: config.containers,
        container_max_instances: config.containers,
        container_registry_credentials: config.container_registry_credentials,
        // Standalone containers run only where the operator configured
        // the runner delivery dir (`[standalone]`).
        edge_security: true,
        standalone_containers: config.standalone.is_some(),
        container_stopped_state: config.standalone.is_some(),
        container_tcp_ports: config.standalone.is_some(),
        standalone_containers_public_tcp: config
            .standalone
            .as_ref()
            .and_then(|s| s.public_tcp.as_ref())
            .map(|p| cell_controller::ack::PublicTcpCapability {
                address: p.address.clone(),
                port_range: [p.port_min, p.port_max],
            }),
        // `[observability]` worker fields render with this
        // generation -- unconditionally on (same reasoning).
        observability: true,
        // `streamingTailConsumers` renders with this generation --
        // unconditionally on (same reasoning).
        streaming_tail_consumers: true,
        tail_consumers: true,
        // `flagship` bindings + `flagshipApps` render with this
        // generation (the pinned workerd ships
        // `cloudflare-internal:flagship`) -- unconditionally on.
        flagship: true,
        // `k2` bindings render with this generation (the pinned
        // workerd ships `cloudflare-internal:k2` and the sysmanifest
        // requires `facade-k2`) -- unconditionally on.
        k2: true,
        email: true,
        // `images` bindings render with this generation (the pinned
        // workerd ships `cloudflare-internal:images-api` and the
        // sysmanifest requires `facade-images`) -- unconditionally on.
        images: true,
        // `secretsStore` bindings render with this generation (the
        // bundled `/workerd/secrets-store.js` worker ships in every
        // pinned binary — upstream, no fork shim) -- unconditionally on.
        secrets_store: true,
        version_metadata: true,
        // `json` bindings decode/render with this generation — the
        // workerd `json` binding kind is native upstream and needs no
        // operator-provided backend.
        json_bindings: true,
        // `vectorize` bindings render with this generation (the pinned
        // workerd ships `cloudflare-internal:vectorize-api` and the
        // sysmanifest requires `facade-vectorize`) -- unconditionally on.
        vectorize: true,
        // `browser` bindings render with this generation (the
        // sysmanifest requires `facade-browser` and the kitesurf engine
        // payload ships in every pinned image) -- unconditionally on.
        browser: true,
        // The facade chain ships in this generation, but AI serving also
        // needs the provider upstream relay; the operator opt-in is the
        // cell-level attestation that both halves are configured.
        ai: config.ai,
        browser_run: browser_run_exec.is_some(),
        container_volume_backup: volume_backup_exec.is_some(),
        container_stopped_volume_archive: volume_backup_exec.is_some(),
        container_volume_restore: volume_restore_exec
            .as_ref()
            .is_some_and(|exec| exec.runner_ready()),
        container_exec: container_exec_exec.is_some(),
    };
    let mut controller = cell_controller::prod::build_controller(
        &config,
        source,
        channel,
        ack,
        // Unverified: production NetworkPolicy applier (k8s client) -- not
        // wired. With `egress_required` (default true) this fails
        // closed: PARTIAL `egress-policy-unavailable` acks and
        // /healthz degradation until a real applier lands.
        None,
        capabilities,
    )
    .unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(2);
    });

    let shared = controller.health();
    // T28/H2: cell identity as a const label on every emitted
    // series — process config is the single source of truth.
    cell_controller::metrics::set_cell_label(&config.cell_id);
    // B12: internal metrics listener (vmagent-scraped `metrics` port).
    if let Some(metrics_addr) = &config.metrics_listen {
        let l = tokio::net::TcpListener::bind(metrics_addr).await?;
        tokio::spawn(async move {
            let _ = axum::serve(l, cell_controller::metrics::router()).await;
        });
        tracing::info!(%metrics_addr, "metrics listener bound");
    }
    let listener = tokio::net::TcpListener::bind(&config.health_listen).await?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, health::router(shared)).await;
    });

    // B9: lease chosen by cron_deps — `[cron_lease] type="kubernetes"`
    // → KubernetesLeaseStore (multi-replica legal); otherwise the
    // single-replica lease with a durable fencing epoch is the leader authority.
    let mut cron = CronRunner::new(
        cron_lease,
        config.cron_holder.clone(),
        cron_lease_ttl,
        cron_log,
        cron_invoker,
    );

    // B7: render-inputs puller — same token/base as desired. Failure
    // never tears down what the host already has (stale inputs keep
    // old generations serving).
    let render_inputs = config.render_inputs_dir.as_ref().map(|dir| {
        let token = std::fs::read_to_string(&config.token_file)
            .expect("token_file unreadable")
            .trim()
            .to_string();
        (
            cell_controller::render_inputs::HttpRenderInputsSource::new(
                &config.control_plane_url,
                &config.cell_id,
                token,
                std::time::Duration::from_secs(5),
                cell_controller::retry::RetryPlan::default(),
            )
            .expect("render-inputs source"),
            dir.clone(),
        )
    });
    // T35: D1 ops executor — own task + own poll cadence (2s): op
    // latency is user-visible (CLI/API waits on the result) while the
    // reconcile loop stays slow. Cursor lives in memory; un-acked ops
    // re-deliver (dedup on seq makes re-execution safe).
    let d1cfg_cell = config.d1sql.clone();
    // W4: persisted execution journal for the legacy channel — same
    // persist-before-ack rule as the generic channel.
    let d1_order_shared = cell_controller::d1ops::D1OrderGuard::default();
    let d1_dedup_path = config
        .fence_file
        .as_ref()
        .and_then(|f| std::path::Path::new(f).parent().map(|d| d.to_path_buf()))
        .or_else(|| config.cron_state_dir.clone())
        .map(|d| d.join("d1ops-executed.json"));
    if let Some(d1cfg) = config.d1sql.clone() {
        let d1_order = d1_order_shared.clone();
        let cp = config.control_plane_url.clone();
        let cell = config.cell_id.clone();
        let token = std::fs::read_to_string(&config.token_file)
            .expect("token_file unreadable")
            .trim()
            .to_string();
        tokio::spawn(async move {
            let timeout = std::time::Duration::from_secs(d1cfg.timeout_secs.max(1));
            let exec = match cell_controller::d1ops::D1OpsExecutor::new(&d1cfg) {
                Ok(e) => e,
                Err(e) => {
                    tracing::error!(%e, "d1ops executor init failed — ops channel disabled");
                    return;
                }
            };
            let src = match cell_controller::d1ops::HttpD1OpsSource::new(
                &cp,
                &cell,
                token.clone(),
                timeout,
            ) {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!(%e, "d1ops source init failed");
                    return;
                }
            };
            let sink =
                match cell_controller::d1ops::HttpD1OpsAckSink::new(&cp, &cell, token, timeout) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::error!(%e, "d1ops ack sink init failed");
                        return;
                    }
                };
            // T35b: pull returns ALL pending ops (seq is SERIAL —
            // allocation order ≠ commit order, so a seq cursor would
            // permanently lose a late-committing op). Dedup by op id.
            let mut seen: cell_controller::d1ops::SeenSet = Default::default();
            let mut executed = match &d1_dedup_path {
                Some(p) => cell_controller::execset::ExecutedSet::load(p.clone()),
                None => {
                    tracing::warn!(
                        "no cell state dir — d1ops dedup is in-memory only (at-least-once)"
                    );
                    cell_controller::execset::ExecutedSet::memory()
                }
            };
            // Issue #880: TIME_TRAVEL/EXPORT/IMPORT run in spawned
            // tasks tracked here so they cannot freeze this loop.
            let mut d1_long_ops = cell_controller::d1ops::D1LongOpTracker::default();
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
            loop {
                tick.tick().await;
                match cell_controller::d1ops::ops_tick(
                    &src,
                    &sink,
                    &exec,
                    &mut seen,
                    &mut executed,
                    &d1_order,
                    &mut d1_long_ops,
                    64,
                )
                .await
                {
                    Ok(n) => {
                        if n > 0 {
                            tracing::info!(n, "d1 ops processed");
                        }
                    }
                    Err(e) => tracing::warn!(%e, "d1 ops tick failed"),
                }
            }
        });
        tracing::info!("d1 ops executor enabled");
    }
    // D1 stage 3: opt-in automatic failover. One probe loop per configured
    // database; the follower CAS stays the single-writer authority and the
    // control plane republishes the signed desired after the report.
    if let Some(d1cfg) = config.d1sql.as_ref() {
        if !d1cfg.auto_failover.is_empty() {
            let token = std::fs::read_to_string(&config.token_file)
                .expect("token_file unreadable")
                .trim()
                .to_string();
            let secret = match of_securefs::load_service_secret(
                std::path::Path::new(&d1cfg.auth_secret_file),
                of_securefs::SecretPurpose::ServiceHmac,
            ) {
                Ok(s) => s.into_bytes(),
                Err(e) => {
                    tracing::error!(%e, "d1 auto-failover auth secret unusable — disabled");
                    return Err(e.into());
                }
            };
            for cfg in d1cfg.auto_failover.clone() {
                let deps = match cell_controller::d1_auto::HttpAutoDeps::new(
                    &config.control_plane_url,
                    &config.cell_id,
                    token.clone(),
                    secret.clone(),
                ) {
                    Ok(d) => std::sync::Arc::new(d),
                    Err(e) => {
                        tracing::error!(%e, "d1 auto-failover disabled — init failed");
                        continue;
                    }
                };
                let probe = cfg.probe_interval();
                let db = cfg.database_id.clone();
                let db_for_task = db.clone();
                let probe_secs = cfg.probe_interval_secs;
                tokio::spawn(async move {
                    let mut auto = cell_controller::d1_auto::AutoFailover::new(cfg.clone());
                    let mut tick = tokio::time::interval(probe);
                    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        tick.tick().await;
                        match auto.tick(&*deps, std::time::Instant::now()).await {
                            cell_controller::d1_auto::AutoOutcome::Healthy => {}
                            outcome => tracing::warn!(
                                db = %db_for_task,
                                ?outcome,
                                "d1 auto-failover tick"
                            ),
                        }
                    }
                });
                tracing::warn!(
                    db = %db,
                    probe_secs,
                    "d1 automatic failover enabled"
                );
            }
        }
    }
    // W3/W4: generic cell-ops channel — workflow instance ops AND
    // (W4) D1 ops. Enabled whenever the cell can reach a pod (same
    // `[[pods]]` bases) OR has a `[d1sql]` data plane; each kind is
    // routed inside `wfops_tick` to whichever executor is wired.
    // Disabled cells simply never pull `/of/cell-ops` — ops expire
    // server-side (fail closed).
    if !config.pods.is_empty()
        || config.d1sql.is_some()
        || storage_purge_exec.is_some()
        || browser_run_exec.is_some()
        || volume_backup_exec.is_some()
        || volume_restore_exec.is_some()
        || container_exec_exec.is_some()
    {
        let cp = config.control_plane_url.clone();
        let cell = config.cell_id.clone();
        let token = std::fs::read_to_string(&config.token_file)
            .expect("token_file unreadable")
            .trim()
            .to_string();
        let pods: Vec<(String, String)> = config
            .pods
            .iter()
            .map(|p| (p.id.clone(), p.readyz.clone()))
            .collect();
        // W3-r2 P0-3: persisted executed-op dedup lives in the cell
        // state dir (fence_file's parent, else cron_state_dir). Absent
        // both ⇒ in-memory only — the documented at-least-once
        // fallback for unconfigured cells.
        let d1_order = d1_order_shared.clone();
        let dedup_path = config
            .fence_file
            .as_ref()
            .and_then(|f| std::path::Path::new(f).parent().map(|d| d.to_path_buf()))
            .or_else(|| config.cron_state_dir.clone())
            .map(|d| d.join("wfops-executed.json"));
        let ctl = controller.dispatch_handle();
        let objstore_cfg = config.objstore.clone();
        let cronrun_holder = config.cron_holder.clone();
        let cronrun_ttl = cron_lease_ttl;
        let cronrun_lease = cronrun_lease.clone();
        let volume_restore_exec_ops = volume_restore_exec.clone();
        tokio::spawn(async move {
            let volume_restore_exec = volume_restore_exec_ops;
            let mut executed = match &dedup_path {
                Some(p) => cell_controller::wfops::ExecutedSet::load(p.clone()),
                None => {
                    tracing::warn!(
                        "no cell state dir — wfops dedup is in-memory only (at-least-once)"
                    );
                    cell_controller::wfops::ExecutedSet::memory()
                }
            };
            let timeout = std::time::Duration::from_secs(15);
            let wf_exec = if pods.is_empty() {
                None
            } else {
                match cell_controller::wfops::WfOpsExecutor::new(&pods, timeout) {
                    Ok(e) => Some(e.with_exclusions(pod_exclusions.clone())),
                    Err(e) => {
                        tracing::error!(%e, "wfops executor init failed — wf kinds disabled");
                        None
                    }
                }
            };
            // CRON_RUN rides the same generic ops channel but shares
            // the automatic cron lease. Capability is the same wired-
            // not-just-configured rule: no valid pods/distributed lease,
            // no manual executor, ops stay PENDING for expiry.
            let cronrun_exec = if cron_capability && !pods.is_empty() {
                match cell_controller::cronrun::CronRunExecutor::new(
                    &pods,
                    std::time::Duration::from_secs(35),
                    cronrun_lease.clone(),
                    cronrun_holder.clone(),
                    cronrun_ttl,
                ) {
                    Ok(e) => Some(e.with_exclusions(pod_exclusions.clone())),
                    Err(e) => {
                        tracing::error!(%e, "cron-run executor init failed — CRON_RUN disabled");
                        None
                    }
                }
            } else {
                None
            };
            // W4: D1 executor for the generic channel — same `[d1sql]`
            // config as the legacy task, independent wiring so one
            // failing executor never disables the other's kinds.
            let d1_exec = match &d1cfg_cell {
                Some(c) => match cell_controller::d1ops::D1OpsExecutor::new(c) {
                    Ok(e) => Some(match &d1_transfer_plane {
                        Some(p) => e.with_transfer_plane(p.clone()),
                        None => e,
                    }),
                    Err(e) => {
                        tracing::error!(%e, "d1 executor init failed — d1 kinds disabled");
                        None
                    }
                },
                None => None,
            };
            // KV1: the data-ops executor shares the STORAGE_PURGE KV
            // backend — `kv` capability is reported only when a backend
            // actually connected (has_kv), so a missing executor here
            // can only mean "no KV backend", which fails closed.
            let kv_exec = storage_purge_exec
                .as_ref()
                .and_then(|s| s.kv_backend())
                .map(|b| {
                    cell_controller::kvops::KvOpsExecutor::new(
                        b as std::sync::Arc<dyn of_provider::kv::KvDataBackend>,
                    )
                });
            let r2_exec = storage_purge_exec
                .as_ref()
                .and_then(|s| s.r2_backend())
                .map(|b| {
                    cell_controller::r2ops::R2OpsExecutor::new(std::sync::Arc::new(b.routed())
                        as std::sync::Arc<dyn of_provider::r2::R2DataBackend>)
                });
            // Q-PUB: publish executor shares the dispatcher's signed
            // of-sql client shape; built independently so a missing
            // [d1sql] disables publish exactly as it disables consume.
            let queue_exec = d1cfg_cell.as_ref().and_then(|d1c| {
                of_securefs::load_service_secret(
                    std::path::Path::new(&d1c.auth_secret_file),
                    of_securefs::SecretPurpose::ServiceHmac,
                )
                .ok()
                .and_then(|sec| {
                    cell_controller::queue_dispatch::QueueSqlClient::new(
                        &d1c.endpoint,
                        sec.into_bytes(),
                        std::time::Duration::from_secs(d1c.timeout_secs.max(1)),
                    )
                    .ok()
                })
                .map(cell_controller::queueops::QueueOpsExecutor::new)
            });
            // AE_QUERY: object store for the analytics query executor —
            // read-only by construction (the bridge refuses writes).
            // Absent/invalid config ⇒ no executor, ops stay PENDING.
            let ae_store: Option<std::sync::Arc<dyn of_objstore::ObjectStore>> =
                match build_objstore_sections(objstore_cfg.as_ref()) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::error!(%e, "objstore init failed — AE_QUERY kind disabled");
                        None
                    }
                };
            if wf_exec.is_none()
                && cronrun_exec.is_none()
                && d1_exec.is_none()
                && storage_purge_exec.is_none()
                && pod_exclusion_exec.is_none()
                && kv_exec.is_none()
                && r2_exec.is_none()
                && browser_run_exec.is_none()
                && volume_backup_exec.is_none()
                && volume_restore_exec.is_none()
                && container_exec_exec.is_none()
            {
                tracing::error!("no executor wired — cell-ops channel disabled");
                return;
            }
            let src = match cell_controller::wfops::HttpCellOpsSource::new(
                &cp,
                &cell,
                token.clone(),
                timeout,
            ) {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!(%e, "wfops source init failed");
                    return;
                }
            };
            let sink =
                match cell_controller::wfops::HttpCellOpsAckSink::new(&cp, &cell, token, timeout) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::error!(%e, "wfops ack sink init failed");
                        return;
                    }
                };
            // AE_QUERY runs spawned and concurrent (up to
            // AE_QUERY_CONCURRENCY at a time) so long queries never
            // stall the serial ops behind them; each task acks directly
            // through this same sink.
            let ae_spawner = ae_store
                .map(|store| cell_controller::ae_query::AeQuerySpawner::new(store, sink.clone()));
            let mut seen: cell_controller::d1ops::SeenSet = Default::default();
            let mut d1_long_ops = cell_controller::d1ops::D1LongOpTracker::default();
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
            loop {
                tick.tick().await;
                // Signed-desired snapshot per tick — the authority for
                // worker→tenant resolution + workflow declaration.
                let (desired, desired_expires_at, _) = ctl.snapshot();
                match cell_controller::wfops::wfops_tick(
                    &src,
                    &sink,
                    wf_exec.as_ref(),
                    d1_exec.as_ref(),
                    storage_purge_exec.as_deref(),
                    cache_purge_exec.as_deref(),
                    pod_exclusion_exec.as_ref(),
                    kv_exec.as_ref(),
                    r2_exec.as_ref(),
                    queue_exec.as_ref(),
                    ae_spawner.as_ref(),
                    cronrun_exec.as_ref(),
                    browser_run_exec.as_deref(),
                    volume_backup_exec.as_deref(),
                    volume_restore_exec.as_deref(),
                    container_exec_exec.as_deref(),
                    &mut seen,
                    &mut executed,
                    desired.as_ref(),
                    desired_expires_at,
                    &d1_order,
                    &mut d1_long_ops,
                    64,
                )
                .await
                {
                    Ok(n) => {
                        if n > 0 {
                            tracing::info!(n, "wf ops processed");
                        }
                    }
                    Err(e) => tracing::warn!(%e, "wf ops tick failed"),
                }
            }
        });
        tracing::info!("wf ops executor enabled");
    }
    // Worker logs: drain every pod's bounded log ring and push to the
    // control plane. Needs `[[pods]]` (loopback bases); absent pods =>
    // collection stays in the pods (bounded rings) and is never read.
    if !config.pods.is_empty() {
        let cp = config.control_plane_url.clone();
        let cell = config.cell_id.clone();
        let token = std::fs::read_to_string(&config.token_file)
            .expect("token_file unreadable")
            .trim()
            .to_string();
        let pods: Vec<(String, String)> = config
            .pods
            .iter()
            .map(|p| (p.id.clone(), p.readyz.clone()))
            .collect();
        let timeout = std::time::Duration::from_secs(10);
        let tick_every = std::time::Duration::from_secs(2);
        match (
            cell_controller::logs::HttpLogSource::new(&pods, timeout),
            cell_controller::logs::HttpLogSink::new(&cp, &cell, token, timeout),
        ) {
            (Ok(src), Ok(sink)) => {
                let ids = src.pod_ids();
                tokio::spawn(async move {
                    let mut shipper =
                        cell_controller::logs::LogShipper::new(src, sink, ids, tick_every);
                    let mut tick = tokio::time::interval(tick_every);
                    let fast_every = std::time::Duration::from_millis(500);
                    let mut fast_tick = tokio::time::interval(fast_every);
                    loop {
                        tokio::select! {
                            _ = tick.tick() => {
                                let r = shipper.tick().await;
                                if r.shipped > 0 {
                                    tracing::debug!(shipped = r.shipped, "worker logs shipped");
                                }
                            }
                            _ = fast_tick.tick() => {
                                let r = shipper.tick_fast().await;
                                if r.shipped > 0 {
                                    tracing::debug!(shipped = r.shipped, "worker logs fast-drained");
                                }
                            }
                        }
                    }
                });
                tracing::info!("worker log shipper enabled");
            }
            (Err(e), _) | (_, Err(e)) => {
                tracing::error!(%e, "worker log shipper init failed — logs stay in pod rings");
            }
        }
    }
    // Meter host requests and provider binding subrequests independently.
    // Extra counter endpoints are not pods and never enter routing/log delivery.
    if !config.pods.is_empty() || !config.meter_sources.is_empty() {
        let cp = config.control_plane_url.clone();
        let cell = config.cell_id.clone();
        let token = std::fs::read_to_string(&config.token_file)
            .expect("token_file unreadable")
            .trim()
            .to_string();
        let timeout = std::time::Duration::from_secs(10);
        let tick_every = std::time::Duration::from_secs(10);
        match (
            cell_controller::meter::HttpMeterSource::for_cell(
                &config.pods,
                &config.meter_sources,
                timeout,
            ),
            cell_controller::meter::HttpMeterSink::new(&cp, &cell, token, timeout),
        ) {
            (Ok(src), Ok(sink)) => {
                let ids = src.pod_ids();
                let boot_id = cell_controller::meter::new_boot_id(&cell);
                tokio::spawn(async move {
                    let mut shipper =
                        cell_controller::meter::MeterShipper::new(src, sink, ids, boot_id);
                    let mut tick = tokio::time::interval(tick_every);
                    loop {
                        tick.tick().await;
                        let end = chrono::Utc::now().timestamp_millis();
                        let start = end - tick_every.as_millis() as i64;
                        let r = shipper.tick(start, end).await;
                        if r.pushed {
                            tracing::debug!(
                                entries = r.entries,
                                scraped = r.scraped,
                                "usage meter batch pushed"
                            );
                        } else if r.scrape_failed > 0 {
                            tracing::debug!(failed = r.scrape_failed, "usage meter scrape failed");
                        }
                    }
                });
                tracing::info!("usage meter shipper enabled");
            }
            (Err(e), _) | (_, Err(e)) => {
                tracing::error!(%e, "usage meter shipper init failed — metering disabled");
            }
        }
    }
    // Per-hostname traffic analytics: drain every pod's completed minutes
    // (read-and-delete), merge them per host-minute, push snapshots to the
    // control plane. The merged accumulator is persisted before every push
    // and reloaded after a restart, so late pod data extends the stored
    // minute instead of overwriting it with a partial snapshot. Exactly one
    // collector per cell must still run — a second live replica would split
    // the drained minutes between two partial snapshots that overwrite each
    // other upstream.
    if let Some(traffic_cfg) = config.traffic_analytics.as_ref() {
        let pod_bases: Vec<(String, String)> = config
            .pods
            .iter()
            .map(|p| (p.id.clone(), p.readyz.clone()))
            .collect();
        let token = std::fs::read_to_string(&config.token_file)
            .expect("token_file unreadable")
            .trim()
            .to_string();
        let timeout = std::time::Duration::from_millis(traffic_cfg.timeout_ms);
        let tick_every = std::time::Duration::from_secs(traffic_cfg.interval_secs.max(5));
        match (
            cell_controller::traffic::HttpTrafficSource::connect(traffic_cfg, &pod_bases),
            cell_controller::traffic::HttpTrafficSink::new(
                &config.control_plane_url,
                &config.cell_id,
                token,
                timeout,
            ),
        ) {
            (Ok(src), Ok(sink)) => {
                let ids = src.pod_ids();
                let cell = config.cell_id.clone();
                let state_dir = config
                    .fence_file
                    .as_ref()
                    .and_then(|f| std::path::Path::new(f).parent().map(|d| d.to_path_buf()))
                    .or_else(|| config.cron_state_dir.clone())
                    .unwrap_or_else(|| std::path::PathBuf::from("."))
                    .join("traffic");
                match cell_controller::traffic::TrafficShipper::new_with_state(
                    src, sink, ids, cell, &state_dir,
                ) {
                    Ok(mut shipper) => {
                        tokio::spawn(async move {
                            let mut tick = tokio::time::interval(tick_every);
                            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                            loop {
                                tick.tick().await;
                                let now = chrono::Utc::now().timestamp_millis().max(0) as u64;
                                let r = shipper.tick(now).await;
                                if r.windows_pushed > 0 {
                                    tracing::debug!(
                                        windows = r.windows_pushed,
                                        pending = shipper.pending(),
                                        "traffic analytics pushed"
                                    );
                                }
                            }
                        });
                        tracing::info!("traffic analytics collector enabled");
                    }
                    Err(e) => {
                        tracing::error!(%e, "traffic merge-state init failed — analytics off");
                    }
                }
            }
            (Err(e), _) | (_, Err(e)) => {
                tracing::error!(%e, "traffic analytics collector init failed — analytics off");
            }
        }
    }
    // Standalone containers status: relay the runner's `status.json` from
    // the `[standalone]` delivery dir to the control plane (design §4.7).
    // Observational only — decoupled from the desired/ack channel.
    if let Some(standalone) = config.standalone.as_ref() {
        let token = std::fs::read_to_string(&config.token_file)
            .expect("token_file unreadable")
            .trim()
            .to_string();
        let timeout = std::time::Duration::from_secs(10);
        let tick_every = std::time::Duration::from_secs(5);
        match cell_controller::container_status::HttpStatusSink::new(
            &config.control_plane_url,
            &config.cell_id,
            token,
            timeout,
        ) {
            Ok(sink) => {
                let src = cell_controller::container_status::FileStatusSource::new(
                    standalone.dir.clone(),
                );
                tokio::spawn(async move {
                    let mut shipper =
                        cell_controller::container_status::StatusShipper::new(src, sink);
                    let mut tick = tokio::time::interval(tick_every);
                    loop {
                        tick.tick().await;
                        let r = shipper
                            .tick(
                                std::time::Instant::now(),
                                chrono::Utc::now().timestamp_millis(),
                            )
                            .await;
                        if r.pushed {
                            tracing::debug!("standalone container status pushed");
                        }
                    }
                });
                tracing::info!("standalone container status shipper enabled");
            }
            Err(e) => {
                tracing::error!(%e, "standalone container status shipper init failed");
            }
        }
        // Container stdout/stderr: the runner spools it under `<dir>/logs`,
        // this ships it through the Worker log pipeline.
        let token = std::fs::read_to_string(&config.token_file)
            .expect("token_file unreadable")
            .trim()
            .to_string();
        match cell_controller::logs::HttpLogSink::new(
            &config.control_plane_url,
            &config.cell_id,
            token,
            timeout,
        ) {
            Ok(sink) => {
                let dir = standalone.dir.clone();
                tokio::spawn(async move {
                    let mut shipper =
                        cell_controller::container_logs::ContainerLogShipper::new(&dir, sink);
                    let mut tick = tokio::time::interval(std::time::Duration::from_secs(3));
                    loop {
                        tick.tick().await;
                        let r = shipper.tick(std::time::Instant::now()).await;
                        if r.shipped > 0 {
                            tracing::debug!(
                                shipped = r.shipped,
                                "standalone container logs pushed"
                            );
                        }
                    }
                });
                tracing::info!("standalone container log shipper enabled");
            }
            Err(e) => {
                tracing::error!(%e, "standalone container log shipper init failed");
            }
        }
    }
    // Periodic cell report: pod metrics + D1/queue stats + Workflow/DO
    // instance listings. Enabled by default when there is anything to
    // report on; `[report] enabled = false` opts out.
    let report_cfg = config.report.clone().unwrap_or_default();
    if report_cfg.enabled && (!config.pods.is_empty() || config.d1sql.is_some()) {
        let token = std::fs::read_to_string(&config.token_file)
            .expect("token_file unreadable")
            .trim()
            .to_string();
        let pods: Vec<(String, String)> = config
            .pods
            .iter()
            .map(|p| (p.id.clone(), p.readyz.clone()))
            .collect();
        let stats = config.d1sql.as_ref().and_then(|cfg| {
            match cell_controller::d1ops::D1OpsExecutor::new(cfg) {
                Ok(e) => Some(e),
                Err(e) => {
                    tracing::warn!(%e, "report stats disabled — d1sql executor init failed");
                    None
                }
            }
        });
        // DO alarm index and report counter baselines: persisted in the cell
        // state dir so they survive controller restarts. Without a state dir
        // the alarm index is memory-only and report baselines are not
        // durable (a restart re-sends cumulative pod counters as a first
        // sample).
        let cell_state_dir = config
            .fence_file
            .as_ref()
            .and_then(|f| std::path::Path::new(f).parent().map(|d| d.to_path_buf()))
            .or_else(|| config.cron_state_dir.clone());
        let alarm_path = cell_state_dir
            .as_deref()
            .map(cell_controller::alarm_index::index_path);
        let report_state_path = cell_state_dir
            .as_deref()
            .map(cell_controller::report::report_state_path);
        if alarm_path.is_none() {
            tracing::warn!(
                "no cell state dir — DO alarm index and report baselines are in-memory only"
            );
        }
        let alarm_index =
            std::sync::Arc::new(cell_controller::alarm_index::AlarmIndex::open(alarm_path));
        match cell_controller::report::HttpReportIo::new(
            &pods,
            &config.control_plane_url,
            &config.cell_id,
            token,
            stats,
            std::time::Duration::from_secs(report_cfg.timeout_secs),
        ) {
            Ok(io) => {
                let ctl = controller.dispatch_handle();
                let cell = config.cell_id.clone();
                let every = std::time::Duration::from_secs(report_cfg.interval_secs);
                let report_index = alarm_index.clone();
                let takeover_view = controller.takeover_view();
                let host_sampler = cell_controller::host_metrics::host_metrics_enabled(
                    config.host_metrics,
                    std::env::var("KUBERNETES_SERVICE_HOST").ok().as_deref(),
                )
                .then(|| {
                    cell_controller::host_metrics::HostSampler::new(
                        cell_controller::host_metrics::LinuxProc,
                        config.cell_id.chars().take(128).collect(),
                        config.host_metrics_mounts.clone(),
                    )
                });
                let container_usage = config.standalone.as_ref().map(|s| {
                    cell_controller::container_usage::ContainerUsageReader::new(s.dir.clone())
                });
                tokio::spawn(async move {
                    let mut reporter = cell_controller::report::Reporter::new(io, cell)
                        .with_alarm_index(report_index)
                        .with_takeover(takeover_view);
                    if let Some(reader) = container_usage {
                        reporter = reporter.with_container_usage(reader);
                    }
                    if let Some(sampler) = host_sampler {
                        reporter = reporter.with_host_sampler(sampler);
                    }
                    if let Some(path) = report_state_path {
                        reporter = reporter.with_state_file(path);
                    }
                    let mut tick = tokio::time::interval(every);
                    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        tick.tick().await;
                        let (desired, _, assignments) = ctl.snapshot();
                        let Some(desired) = desired else { continue };
                        let now = Utc::now().timestamp_millis();
                        match reporter.tick(&desired, &assignments, now).await {
                            Ok(out) if out.errors.is_empty() => tracing::debug!(
                                pods = out.pods,
                                d1 = out.d1,
                                queues = out.queues,
                                workflows = out.workflows,
                                do_classes = out.do_classes,
                                "cell report pushed"
                            ),
                            Ok(out) => tracing::warn!(
                                pods = out.pods,
                                errors = ?out.errors,
                                "cell report pushed with collection errors"
                            ),
                            Err(e) => tracing::warn!(%e, "cell report push failed"),
                        }
                    }
                });
                // Stage 2: consume the alarm index and wake due tenants. The
                // host owns workerd's alarm scheduler; this task only starts
                // the generation, then the next class scan clears the entry.
                let wake_pods = pods.clone();
                let wake_index = alarm_index.clone();
                let ctl_wake = controller.dispatch_handle();
                tokio::spawn(async move {
                    let transport = match cell_controller::alarm_wake::HttpAlarmWake::new(
                        &wake_pods,
                        std::time::Duration::from_secs(15),
                    ) {
                        Ok(t) => t,
                        Err(e) => {
                            tracing::error!(%e, "do alarm wake transport init failed");
                            return;
                        }
                    };
                    let waker = cell_controller::alarm_wake::AlarmWaker::new(wake_index);
                    let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
                    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        tick.tick().await;
                        let (_, _, assignments) = ctl_wake.snapshot();
                        let now_ms = Utc::now().timestamp_millis().max(0) as u64;
                        let out = waker
                            .tick(&assignments, &transport, std::time::Instant::now(), now_ms)
                            .await;
                        if out.sent > 0 || out.failed > 0 || out.unassigned > 0 {
                            tracing::info!(
                                due = out.due,
                                sent = out.sent,
                                ok = out.ok,
                                failed = out.failed,
                                unassigned = out.unassigned,
                                "do alarm wake tick"
                            );
                        }
                    }
                });
                tracing::info!(
                    interval_secs = report_cfg.interval_secs,
                    "cell report enabled"
                );
            }
            Err(e) => tracing::error!(%e, "cell report disabled — init failed"),
        }
    }
    // T37b: queue consumer dispatcher — same data-plane authority as
    // d1ops (`[d1sql]` endpoint+secret); absent config ⇒ disabled.
    // Tick rides the main loop cadence (1s sub-tick below).
    if let Some(dispatcher) =
        cell_controller::prod::queue_dispatch_deps(&config).unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(2);
        })
    {
        tracing::info!("queue dispatcher enabled");
        // Independent 1s task: the semantics of consumer maxBatchTimeout >=1s require
        // a claim cadence finer than the reconcile period (T37b section 8).
        let ctl = controller.dispatch_handle();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let (desired, expires_at, assignments) = ctl.snapshot();
                let out = dispatcher
                    .tick(desired.as_ref(), expires_at, &assignments, Utc::now())
                    .await;
                if out.lease_lost > 0 || out.claim_errors > 0 {
                    tracing::debug!(
                        lease_lost = out.lease_lost,
                        claim_errors = out.claim_errors,
                        "queue dispatch tick"
                    );
                }
            }
        });
    }
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(
        config.poll_interval_secs.max(1),
    ));
    loop {
        interval.tick().await;
        let now = Utc::now();
        if let Some((source, dir)) = &render_inputs {
            match source.fetch().await {
                Ok(Some(fetched)) => {
                    // B1: commit ONLY after the write lands — a failed
                    // write must re-fetch next tick, never skip forever.
                    match cell_controller::render_inputs::write_render_inputs(dir, &fetched.payload)
                    {
                        Ok(()) => source.commit(&fetched),
                        Err(e) => tracing::warn!(
                            error = %e,
                            "render-inputs write failed — previous file kept, will retry"
                        ),
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    cell_controller::metrics::poll_error("render_inputs");
                    tracing::warn!(error = %e, "render-inputs pull failed — previous file kept")
                }
            }
        }
        if let Some(exec) = &volume_restore_exec {
            controller.set_container_volume_restore_capability(exec.runner_ready());
        }
        match controller.reconcile_once(now).await {
            ReconcileOutcome::Applied { revision, .. } => {
                tracing::info!(revision, "desired applied")
            }
            ReconcileOutcome::Converging {
                revision,
                ref pending_pods,
            } => {
                tracing::info!(
                    revision,
                    ?pending_pods,
                    "desired delivered; pods still switching"
                )
            }
            ReconcileOutcome::Partial {
                revision,
                ref failed_pods,
                ..
            } => {
                tracing::warn!(revision, ?failed_pods, "desired partially applied")
            }
            ReconcileOutcome::Rejected { reason, .. } => {
                tracing::warn!(reason = reason.code(), "desired rejected")
            }
            ReconcileOutcome::PullFailed(ref e) => {
                cell_controller::metrics::poll_error("desired");
                tracing::warn!(%e, "desired pull failed")
            }
            ReconcileOutcome::NoPublication => tracing::debug!("no publication yet"),
            ReconcileOutcome::EgressUnavailable { revision } => {
                tracing::warn!(revision, "egress policy unconfirmed — tenants held back")
            }
            ReconcileOutcome::AlreadyApplied { .. } => {}
        }
        controller.probe_tick(now).await;
        let cron_outcome = controller.cron_tick(&mut cron, Utc::now()).await;
        if cron_outcome.not_leader {
            tracing::debug!("cron: not leader");
        }
    }
}

/// Build the read-only object store for the AE query executor from
/// `[objstore]`. Returns Ok(None) when the section is absent — the kind
/// then has no executor (fail closed by omission, not by error).
fn build_objstore_sections(
    objstore: Option<&cell_controller::prod::ObjstoreToml>,
) -> Result<Option<std::sync::Arc<dyn of_objstore::ObjectStore>>, String> {
    let Some(o) = objstore else {
        return Ok(None);
    };
    match o.backend.as_deref() {
        Some("fs") => {
            let fs = o.fs.as_ref().ok_or("objstore.fs missing")?;
            let store = of_objstore::FsStore::new(fs.root.clone())
                .map_err(|e| format!("objstore fs: {e}"))?;
            tracing::info!(root = %fs.root.display(), "objstore backend = fs");
            Ok(Some(std::sync::Arc::new(store)))
        }
        Some("s3") => {
            let s3 = o.s3.as_ref().ok_or("objstore.s3 missing")?;
            let access = of_securefs::load_service_secret(
                &s3.access_key_file,
                of_securefs::SecretPurpose::Credential,
            )
            .map_err(|e| format!("objstore s3 access key file: {e}"))?;
            let secret = of_securefs::load_service_secret(
                &s3.secret_key_file,
                of_securefs::SecretPurpose::Credential,
            )
            .map_err(|e| format!("objstore s3 secret key file: {e}"))?;
            let cfg = of_objstore::S3StoreConfig {
                endpoint: s3.endpoint.clone(),
                region: s3.region.clone(),
                bucket: s3.bucket.clone(),
                access_key: String::from_utf8_lossy(&access.into_bytes())
                    .trim()
                    .to_string(),
                secret_key: of_objstore::sigv4::SecretString::new(
                    String::from_utf8_lossy(&secret.into_bytes())
                        .trim()
                        .to_string(),
                ),
                timeout: std::time::Duration::from_millis(s3.timeout_ms),
                conditional_writes: s3.conditional_writes,
                retries: 2,
                prefix: s3.prefix.clone().unwrap_or_default(),
            };
            let store = of_objstore::S3Store::new(cfg).map_err(|e| format!("objstore s3: {e}"))?;
            tracing::info!(endpoint = %s3.endpoint, bucket = %s3.bucket, "objstore backend = s3");
            Ok(Some(std::sync::Arc::new(store)))
        }
        Some(other) => Err(format!("objstore backend '{other}' unsupported")),
        None => Ok(None),
    }
}
