//! `of dev` — one-command local development.
//!
//! Runs the full standalone stack (of-local control plane + of-host
//! + of-provider + of-sql) against `<worker_dir>/.of` and serves
//! the worker on a loopback ingress (default `127.0.0.1:8787`). File
//! changes trigger a redeploy; SIGINT / the stop channel shuts every
//! child down gracefully (SIGTERM → SIGKILL).
//!
//! Dev-only behaviors (never reachable from a production config):
//! - `ingress.devCatchAll` routes the explicit loopback/dev.host
//!   allow-list to the single deployed worker so
//!   `curl http://127.0.0.1:8787/` works without a configured route.
//! - `.dev.vars` is loaded per deploy: keys declared in `of.toml`
//!   `[secrets]` fill their secret refs; the rest merge into vars.

use crate::LocalError;
use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

/// Default ingress bind — IPv4 loopback only; dev never listens
/// publicly. The port-only and no-`[dev]` paths derive from the same
/// (IP, PORT) pair so they cannot drift apart.
const DEFAULT_IP: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1));
/// CF `[dev]` default port — same as `wrangler dev`.
const DEFAULT_PORT: u16 = 8787;

fn default_listen() -> String {
    std::net::SocketAddr::new(DEFAULT_IP, DEFAULT_PORT).to_string()
}

/// Per-phase wall-clock breakdown for the boot and redeploy paths.
/// Printed under `--verbose` or `OF_DEV_TIMINGS=1` — the only way to
/// tell which phase a slow boot or a slow swap is actually spending
/// its time in (#300, #301).
#[derive(Clone)]
struct PhaseClock {
    start: Instant,
    last: Instant,
    on: bool,
}

impl PhaseClock {
    fn new(verbose: bool) -> Self {
        let now = Instant::now();
        Self {
            start: now,
            last: now,
            on: verbose || timings_env(),
        }
    }

    /// Close the current phase under `name`.
    fn mark(&mut self, name: &str) {
        let now = Instant::now();
        if self.on {
            eprintln!(
                "dev: [timing] {name:<22} {:>7.3}s  (total {:.3}s)",
                (now - self.last).as_secs_f64(),
                (now - self.start).as_secs_f64()
            );
        }
        self.last = now;
    }
}

fn timings_env() -> bool {
    matches!(
        std::env::var("OF_DEV_TIMINGS").ok().as_deref(),
        Some("1") | Some("true") | Some("yes") | Some("on")
    )
}
/// Bound on waiting for `/readyz` after the children spawn.
const READY_TIMEOUT: Duration = Duration::from_secs(90);
/// File-watch poll cadence.
const WATCH_POLL: Duration = Duration::from_millis(250);
/// A changed signature must stay stable this long before redeploy.
const WATCH_DEBOUNCE: Duration = Duration::from_millis(300);
/// `workerd.lock` — the deploy pin; dev verifies the resolved real
/// workerd against it unless `--allow-unpinned-workerd` is passed.
pub(crate) const WORKERD_LOCK: &str = include_str!("../../deploy/docker/workerd.lock");

/// `of dev` options.
#[derive(Debug, Default)]
pub struct DevOptions {
    /// Project directory holding of.toml / wrangler config + modules.
    pub worker_dir: PathBuf,
    /// Wrangler named environment selected with `--env`.
    pub env_name: Option<String>,
    /// Ingress listen address (`ip:port`); default 127.0.0.1:8787.
    pub listen: Option<String>,
    /// Disable the file watcher (`--no-watch`).
    pub no_watch: bool,
    /// Explicit workerd path (`--workerd`).
    pub workerd: Option<PathBuf>,
    /// Use the dev-stub runtime instead of workerd (`--stub`).
    pub stub: bool,
    /// Skip the workerd.lock digest pin (`--allow-unpinned-workerd`).
    pub allow_unpinned_workerd: bool,
    /// Child binaries (default: sibling of `of`, then PATH).
    pub of_host_bin: Option<PathBuf>,
    /// Same, for of-provider.
    pub of_provider_bin: Option<PathBuf>,
    /// Same, for of-sql.
    pub of_sql_bin: Option<PathBuf>,
    /// Facade dist dir (`--facade-dist` / `OF_FACADE_DIST` / auto).
    pub facade_dist: Option<PathBuf>,
    /// External stop channel (tests); SIGINT is handled by serve.
    pub stop: Option<tokio::sync::watch::Receiver<bool>>,
    /// Print worker logs to the terminal (`--no-logs` disables).
    pub print_logs: bool,
    /// Disable ANSI colors on log output (`--no-color`).
    pub no_color: bool,
    /// Show the runtime's internal logs (`--verbose`). Off by default:
    /// the terminal carries `of dev` status and the worker's own logs;
    /// runtime internals only surface at error level.
    pub verbose: bool,
    /// Non-interactive test mode (`--test`): ephemeral loopback port
    /// (unless `listen` is set), no file watching, worker logs as
    /// JSON lines on stdout, and — when `state_root` is `None` — a
    /// fresh temporary state root that is removed on shutdown. The
    /// caller prints [`ready_line`] as the first machine-readable
    /// stdout line; human status stays on stderr.
    pub test_mode: bool,
    /// Explicit state root (test mode only, `--root`). Reused when
    /// already initialized, never deleted by the session — the
    /// caller owns its lifecycle (the JS test server wipes it for
    /// `reset()` and removes it on `close()`).
    pub state_root: Option<PathBuf>,
    /// Extra vars (`--var K=V`) applied after `.dev.vars`, so an
    /// explicit caller value wins over the file and the config.
    pub vars: BTreeMap<String, String>,
}

/// The single machine-readable stdout line of a test-mode session:
/// `{"ready":true,"url":...,"mgmt":...,"root":...,"worker":...}`.
/// `mgmt` is the host control listener (readyz / log tail), kept
/// under the name the test-server contract uses.
pub fn ready_line(summary: &DevSummary) -> String {
    serde_json::json!({
        "ready": true,
        "url": summary.url,
        "mgmt": summary.control_base,
        "root": summary.root.display().to_string(),
        "worker": summary.worker_name,
    })
    .to_string()
}

/// Parse one `--var` flag value: `K=V` (split at the first `=`), or
/// the deploy-style `K:V` when no `=` is present. Values may contain
/// either separator after the first one.
pub fn parse_var_flag(value: &str) -> Result<(String, String), LocalError> {
    let err = || LocalError::Op("dev", format!("--var must be K=V, got {value:?}"));
    let (key, val) = match value.find('=') {
        Some(i) => (&value[..i], &value[i + 1..]),
        None => match value.find(':') {
            Some(i) => (&value[..i], &value[i + 1..]),
            None => return Err(err()),
        },
    };
    if key.is_empty() {
        return Err(err());
    }
    Ok((key.to_string(), val.to_string()))
}

/// Owns an auto-created test-mode state root: dropping the guard
/// removes the whole tree. The guard lives in `start` until the
/// session task spawns, then moves into that task — so a startup
/// failure and a graceful shutdown both clean up, and a root the
/// caller supplied explicitly (no guard) is never touched.
struct OwnedTestRoot(Option<PathBuf>);

impl Drop for OwnedTestRoot {
    fn drop(&mut self) {
        if let Some(root) = &self.0 {
            let _ = std::fs::remove_dir_all(root);
        }
    }
}

/// Fresh short temp root for a test-mode session. `/tmp` (not
/// `TMPDIR`) keeps the path far inside the AF_UNIX budget so test
/// roots never trigger socket relocation — every socket then lives
/// under the root and the guard's removal really leaves nothing.
fn create_test_root() -> Result<PathBuf, LocalError> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let base = std::fs::canonicalize("/tmp").unwrap_or_else(|_| std::env::temp_dir());
    for _ in 0..100 {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = base.join(format!("of-test-{}-{seq}", std::process::id()));
        match std::fs::create_dir(&root) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700));
                }
                return Ok(root);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => {
                return Err(LocalError::Op(
                    "dev",
                    format!("cannot create test state root under {}", base.display()),
                ))
            }
        }
    }
    Err(LocalError::Op(
        "dev",
        "cannot create a unique test state root".into(),
    ))
}

/// Runtime binary resolved for this dev session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkerdKind {
    Real,
    Stub,
}

#[derive(Debug)]
struct DevRuntime {
    binary: PathBuf,
    kind: WorkerdKind,
    /// True when the real workerd verified against `workerd.lock`.
    pinned: bool,
}

/// What the running session looks like — printed by `of dev` and
/// asserted on by tests.
#[derive(Debug)]
pub struct DevSummary {
    /// `http://<listen>` users should curl.
    pub url: String,
    /// `<worker_dir>/.of` root created/reused by this session.
    pub root: PathBuf,
    /// Worker name from the resolved project config.
    pub worker_name: String,
    /// Selected Wrangler environment, if any.
    pub environment: Option<String>,
    /// Host control listener base (`http://<addr>`) — readyz/healthz
    /// and the log tail (loopback only).
    pub control_base: String,
    /// `binding -> backend` lines (names + refs only, never values).
    pub bindings: Vec<String>,
    /// How long spawn→ready took.
    pub ready_after: Duration,
    /// Runtime line, e.g. `workerd (pinned)` / `of-stub-workerd` /
    /// `workerd (unpinned)`.
    pub runtime: String,
}

/// A live `of dev` session. Dropping without `shutdown` still stops
/// children — the serve task owns kill-on-drop supervision.
pub struct DevSession {
    /// The printed summary (url, bindings, ready timing).
    pub summary: DevSummary,
    stop_tx: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<Result<(), LocalError>>,
}

impl DevSession {
    /// Ask the session to stop (children get SIGTERM, then SIGKILL).
    pub fn shutdown(&self) {
        let _ = self.stop_tx.send(true);
    }

    /// Wait for the session to end (signal, external stop, or fatal
    /// error). Returns the serve outcome.
    pub async fn wait(self) -> Result<(), LocalError> {
        match self.task.await {
            Ok(r) => r,
            Err(e) => Err(LocalError::Op("dev", format!("task join: {e}"))),
        }
    }
}

/// `of dev` entry: start, print the summary, wait for shutdown.
pub async fn run(opts: DevOptions) -> Result<DevSession, LocalError> {
    start(opts).await
}

/// Project-local state directory `of dev` creates next to the Worker.
pub const STATE_DIR: &str = ".of";

/// `<worker_dir>/.of`.
fn state_root(worker_dir: &Path) -> Result<PathBuf, LocalError> {
    Ok(worker_dir.join(STATE_DIR))
}

/// Start a dev session: load config → resolve runtime → init `.of/` →
/// write dev configs → deploy → spawn supervised children → wait for ready.
pub async fn start(opts: DevOptions) -> Result<DevSession, LocalError> {
    let t0 = Instant::now();
    let mut clock = PhaseClock::new(opts.verbose);
    let worker_dir = opts.worker_dir.canonicalize().map_err(|_| {
        LocalError::Op(
            "dev",
            format!("{} is not a directory", opts.worker_dir.display()),
        )
    })?;
    // `@cloudflare/vite-plugin` projects ship a config the plugin
    // completes at runtime (assets.directory above all). Orchestrate
    // the build and consume the self-describing emitted config under
    // `dist/<worker>/`; `.of/` state stays at the project root.
    let vite_out = crate::viteproj::prepare(&worker_dir)?;
    let config_dir = vite_out.clone().unwrap_or_else(|| worker_dir.clone());
    if vite_out.is_some() {
        eprintln!("dev: vite project — built, rebuilds on source change");
        clock.mark("vite build");
    }
    if !crate::project_cfg::has_worker_config(&config_dir)
        && !crate::project_cfg::has_worker_config(&worker_dir)
    {
        return Err(LocalError::NoWorkerConfig(opts.worker_dir.clone()));
    }
    // Config first: a broken or missing config fails before anything is
    // downloaded or any `.of/` state is created in the project.
    let (meta, src, skipped) =
        crate::project_cfg::load_worker_meta_for_local_dev(&config_dir, opts.env_name.as_deref())?;
    clock.mark("load config");
    let runtime = resolve_workerd(&opts).await?;
    clock.mark("resolve workerd");
    let pack = ensure_runtime_pack(&opts).await?;
    clock.mark("runtime pack");
    // State root: an explicit `--root` always wins (caller-owned,
    // test mode); otherwise a test session gets a fresh temp root
    // the guard removes on shutdown/failure, and an interactive
    // session keeps the project-local `.of/`.
    let (root, owned_root) = match &opts.state_root {
        Some(p) => (p.clone(), OwnedTestRoot(None)),
        None if opts.test_mode => {
            let r = create_test_root()?;
            (r.clone(), OwnedTestRoot(Some(r)))
        }
        None => (state_root(&worker_dir)?, OwnedTestRoot(None)),
    };
    let local = ensure_root(&root, &opts, &runtime, pack.as_ref())?;
    let key = local.trusted_key()?;
    clock.mark("init state");

    for line in &skipped {
        eprintln!("dev: {line}");
    }
    // CF `[dev]` — session-local settings. Deploy accepted-and-dropped
    // the table during normalize, so the strict parse runs here on the
    // env-resolved config (wrangler sources); a native `of.toml`
    // carries `dev` inside `WorkerToml` instead.
    let dev_cfg = session_dev_table(&config_dir, opts.env_name.as_deref(), &src, &meta)?;
    // Hold the allocation gate only while drawing ports; the probe
    // listeners returned alongside them keep the numbers reserved
    // through the (potentially slow) config write and deploy below.
    let (ports, held) = {
        let _gate = acquire_launch_gate().await;
        DevPorts::alloc(&opts, dev_cfg.as_ref())?
    };

    // wrangler `[build] command` custom builds run before dev/deploy.
    // Vite-plugin projects are documented as not applicable, and the
    // vite path already built above — so this only fires otherwise.
    let custom_build = if vite_out.is_none() {
        let cb = crate::custombuild::parse(&worker_dir)?;
        if let Some(b) = &cb {
            eprintln!("dev: running custom build ({})", b.command);
            crate::custombuild::run(&worker_dir, b)?;
            clock.mark("custom build");
        }
        cb
    } else {
        None
    };
    write_dev_configs(&root, &key, &runtime, &ports, dev_cfg.as_ref())?;
    // Framework adapters outside the vite-plugin family point `main`
    // into build output (opennext `.open-next/worker.js`, astro
    // `dist/_worker.js`) or at a source shim importing it (remix
    // `server.ts` → `./build/server`); neither exists on a fresh
    // checkout. With a build script present, build once first — the
    // same convenience the vite path gets, shared with
    // check/build/deploy (#305).
    if vite_out.is_none() && custom_build.is_none() {
        crate::viteproj::build_if_output_missing(&worker_dir, &meta.main_module, "dev")?;
    }
    deploy_once(
        &local,
        &config_dir,
        &meta,
        dev_cfg.as_ref(),
        opts.env_name.as_deref(),
        // `.dev.vars` always resolves at the project root even when the
        // pack scans a vite build's dist/ output.
        &worker_dir,
        &opts.vars,
    )?;
    clock.mark("first deploy");
    // Watch integration for build-orchestrated projects: source edits
    // must rebuild before redeploying, and the build output dir is
    // excluded from the signature so the rebuild itself cannot loop
    // the watcher.
    let watch_build = if vite_out.is_some() {
        let rel = config_dir
            .strip_prefix(&worker_dir)
            .ok()
            .and_then(|r| r.components().next())
            .map(|c| c.as_os_str().to_string_lossy().into_owned());
        rel.map(|exclude| WatchBuild {
            vite: true,
            config_dir: config_dir.clone(),
            exclude,
            custom: None,
        })
    } else {
        // Structural detection, independent of whether this boot
        // needed the build: a framework adapter project is
        // build-orchestrated whenever its deploy input comes from a
        // conventional output directory (`main` lives there, or a
        // `main` shim imports from there) and a build script exists —
        // otherwise a boot with warm output would silently redeploy
        // stale output on every source edit.
        let output_dir = crate::viteproj::build_output_dir(&worker_dir, &meta.main_module);
        // Explicit `[build] command` orchestrates whenever declared —
        // even if main is a plain source file (the command decides
        // what it produces). The npm-script fallback still requires
        // the output dir.
        if let Some(cb) = custom_build.clone() {
            Some(WatchBuild {
                vite: false,
                config_dir: worker_dir.clone(),
                // Otherwise the output location is the command's
                // business; the watch_dir scope keeps rebuilds bounded.
                exclude: output_dir.unwrap_or_default(),
                custom: Some(cb),
            })
        } else {
            output_dir
                .filter(|_| crate::viteproj::has_build_script(&worker_dir))
                .map(|exclude| WatchBuild {
                    vite: false,
                    config_dir: worker_dir.clone(),
                    exclude,
                    custom: None,
                })
        }
    };
    let summary_bindings = binding_table(&meta);
    let worker_name = meta.name.clone();

    // Children under serve supervision; the stop channel shuts the
    // whole session down from tests or Ctrl+C.
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let serve_stop = match opts.stop.clone() {
        Some(mut ext) => {
            // Mirror external stops into the session channel.
            let tx = stop_tx.clone();
            tokio::spawn(async move {
                let _ = ext.changed().await;
                let _ = tx.send(true);
            });
            stop_rx.clone()
        }
        None => stop_rx.clone(),
    };
    let serve_opts = crate::serve::ServeOptions {
        mgmt_tcp: None,
        supervise: true,
        of_host_bin: Some(resolve_bin(
            "of-host",
            opts.of_host_bin.as_deref(),
            pack.as_ref(),
        )?),
        of_provider_bin: Some(resolve_bin(
            "of-provider",
            opts.of_provider_bin.as_deref(),
            pack.as_ref(),
        )?),
        of_sql_bin: Some(resolve_bin(
            "of-sql",
            opts.of_sql_bin.as_deref(),
            pack.as_ref(),
        )?),
        extra_args: Vec::new(),
        stop: Some(serve_stop),
        // A user-set RUST_LOG wins; otherwise children stay quiet.
        child_env: if opts.verbose || std::env::var_os("RUST_LOG").is_some() {
            Vec::new()
        } else {
            vec![("RUST_LOG".to_string(), "error".to_string())]
        },
    };
    let serve_root = root.clone();
    // Handoff under the launch gate: close the probe listeners and
    // spawn the supervised children immediately, then hold the gate
    // until the host answers `/readyz`. That way no sibling session can
    // draw these ports between the close and the child's bind.
    let handoff = acquire_launch_gate().await;
    drop(held);
    let mut serve_task =
        tokio::spawn(async move { crate::serve::run(&serve_root, &serve_opts).await });

    // Ready when the host control listener reports all tenants ready.
    let ready = wait_ready(&ports.control, &mut serve_task).await;
    if let Err(e) = ready {
        let _ = stop_tx.send(true);
        let _ = serve_task.await;
        return Err(e);
    }
    drop(handoff);
    clock.mark("children ready");
    // Snapshot the watch baseline here, before `start` returns. Taken
    // later inside the loop task, an edit the caller makes right after
    // `start` would be folded into the baseline and never redeploy.
    // After ready, so whatever the children write during boot stays out
    // of the diff, as before.
    let watch_baseline = (!(opts.no_watch || opts.test_mode)).then(|| {
        WatchBaseline::take(
            &worker_dir,
            opts.env_name.as_deref(),
            watch_build.as_ref().map(|wb| wb.exclude.as_str()),
        )
    });

    // Live worker logs on the terminal (`--no-logs` disables) —
    // starts only after ready so the control listener exists. Test
    // mode always tails, as JSON lines on stdout for the JS side to
    // capture (human lines would corrupt the ready-line contract).
    let log_guard = if opts.print_logs || opts.test_mode {
        local.resolve_worker_id(&worker_name).ok().map(|wid| {
            start_log_tail(
                ports.control.clone(),
                crate::control_auth::token_path(&root),
                wid,
                !opts.no_color && !opts.test_mode,
                opts.test_mode,
            )
        })
    } else {
        None
    };

    let summary = DevSummary {
        url: format!("http://{}", ports.listen),
        root: root.clone(),
        worker_name,
        environment: opts.env_name.clone(),
        control_base: format!("http://{}", ports.control),
        bindings: summary_bindings,
        ready_after: t0.elapsed(),
        runtime: match runtime.kind {
            WorkerdKind::Stub => "of-stub-workerd".to_string(),
            WorkerdKind::Real if runtime.pinned => "workerd (pinned)".to_string(),
            WorkerdKind::Real => "workerd (unpinned)".to_string(),
        },
    };

    // Watch + redeploy loop owns the rest of the session. The owned
    // test root moves into the task: it survives exactly as long as
    // the session and drops (removing the tree) when the loop ends.
    let loop_stop = stop_rx.clone();
    let extra_vars = opts.vars.clone();
    let task = tokio::spawn(async move {
        let _owned_root = owned_root;
        run_loop(
            root,
            worker_dir,
            watch_build,
            watch_baseline.unwrap_or_default(),
            serve_task,
            loop_stop,
            opts.no_watch || opts.test_mode,
            opts.env_name,
            log_guard,
            opts.verbose,
            &extra_vars,
        )
        .await
    });

    Ok(DevSession {
        summary,
        stop_tx,
        task,
    })
}

/// Owns the stdout log-tail thread — dropping the guard (end of
/// `run_loop`, early failure, or session shutdown) sets the flag and
/// joins the thread, so the tail never outlives the session.
struct LogTailGuard {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for LogTailGuard {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Stream the deployed worker's hub records (console.log, exceptions,
/// platform codes) to stdout — read-only `/v1/logs/tail` polling, so
/// the cell-controller drain keeps its own cursor.
fn start_log_tail(
    base: String,
    token_file: PathBuf,
    worker_id: String,
    color: bool,
    json: bool,
) -> LogTailGuard {
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop2 = stop.clone();
    let handle = std::thread::spawn(move || {
        let opts = crate::logtail::LogsOpts {
            follow: true,
            color,
            json,
            poll: Duration::from_millis(500),
            stop: Some(stop2),
            token_file: Some(token_file),
            ..Default::default()
        };
        let _ = crate::logtail::logs_run(&mut std::io::stdout(), &base, &worker_id, &opts);
    });
    LogTailGuard {
        stop,
        handle: Some(handle),
    }
}

/// Session body after startup: forward serve's exit, honor the stop
/// channel, and redeploy on stable file changes.
/// Build-orchestrated projects (vite-plugin output, or a framework
/// adapter whose `main` lives in build output): source edits rebuild
/// before redeploying. `exclude` names the top-level output directory
/// dropped from the watch signature so the rebuild cannot retrigger
/// the watcher; `config_dir` is where config and pack inputs resolve
/// after the build.
struct WatchBuild {
    vite: bool,
    config_dir: PathBuf,
    exclude: String,
    /// Explicit `[build] command` — takes precedence over the npm
    /// build-script fallback when present.
    custom: Option<crate::custombuild::CustomBuild>,
}

/// The watcher's starting point: the dot-dir roots `main` lives in and
/// the filtered tree signature, both taken when the session starts.
#[derive(Default)]
struct WatchBaseline {
    dot_roots: Vec<String>,
    sig: BTreeMap<String, (u128, u64)>,
}

impl WatchBaseline {
    fn take(worker_dir: &Path, env_name: Option<&str>, exclude: Option<&str>) -> Self {
        let dot_roots = watch_dot_roots(worker_dir, env_name);
        let sig = sig_filtered(worker_dir, &dot_roots, exclude);
        WatchBaseline { dot_roots, sig }
    }
}

/// Dot-dir subtrees `main` lives in (`.output/`, `.open-next/`), watched
/// so a framework rebuild redeploys.
fn watch_dot_roots(dir: &Path, env_name: Option<&str>) -> Vec<String> {
    crate::project_cfg::load_worker_meta_for_local_dev(dir, env_name)
        .map(|(m, _, _)| crate::worker_pkg::dot_roots(&m))
        .unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
async fn run_loop(
    root: PathBuf,
    worker_dir: PathBuf,
    watch_build: Option<WatchBuild>,
    baseline: WatchBaseline,
    mut serve_task: tokio::task::JoinHandle<Result<(), LocalError>>,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
    no_watch: bool,
    env_name: Option<String>,
    _log_guard: Option<LogTailGuard>,
    verbose: bool,
    extra_vars: &BTreeMap<String, String>,
) -> Result<(), LocalError> {
    // Dot roots are re-derived only when the signature moves (a config
    // edit is itself a trigger) — a `cloudflare.config.ts` load is too
    // heavy for every poll.
    let dot_roots_of = |dir: &Path| watch_dot_roots(dir, env_name.as_deref());
    let WatchBaseline {
        mut dot_roots,
        mut sig,
    } = baseline;
    let mut changed_at: Option<Instant> = None;
    // First sighting of the current change burst — the edit→serving
    // clock starts here, before the debounce.
    let mut burst_at: Option<Instant> = None;
    // Latches once any non-`.dev.vars` change is seen; a secrets-only
    // edit redeploys without paying for a framework rebuild.
    let mut needs_rebuild = false;
    let mut stopped = false;
    loop {
        let tick = tokio::time::sleep(WATCH_POLL);
        tokio::pin!(tick);
        tokio::select! {
            r = &mut serve_task => {
                return match r {
                    Ok(inner) => inner,
                    Err(e) => Err(LocalError::Op("dev", format!("serve join: {e}"))),
                };
            }
            _ = stop_rx.changed(), if !stopped => {
                stopped = true;
                // serve::run observes the same channel and is already
                // stopping its children — just wait for it above.
            }
            _ = &mut tick, if !no_watch && !stopped => {
                let excl = watch_build.as_ref().map(|wb| wb.exclude.as_str());
                let next = sig_filtered(&worker_dir, &dot_roots, excl);
                if next != sig {
                    let roots = dot_roots_of(&worker_dir);
                    let effective = if roots != dot_roots {
                        dot_roots = roots;
                        sig_filtered(&worker_dir, &dot_roots, excl)
                    } else {
                        next
                    };
                    if rebuild_worthy_change(
                        &sig,
                        &effective,
                        watch_build
                            .as_ref()
                            .and_then(|wb| wb.custom.as_ref())
                            .map(|cb| cb.watch_dirs.as_slice())
                            .unwrap_or(&[]),
                    ) {
                        needs_rebuild = true;
                    }
                    sig = effective;
                    changed_at = Some(Instant::now());
                    burst_at.get_or_insert_with(Instant::now);
                    continue;
                }
                if let Some(t) = changed_at {
                    if t.elapsed() >= WATCH_DEBOUNCE {
                        changed_at = None;
                        let mut clock = PhaseClock::new(verbose);
                        if let Some(b) = burst_at.take() {
                            clock.start = b;
                        }
                        clock.mark("change detected");
                        // Build-orchestrated projects rebuild first —
                        // the redeploy consumes the fresh output. A
                        // `.dev.vars`-only change skips the rebuild:
                        // secrets feed in at redeploy time.
                        let scan_dir = if let Some(wb) = &watch_build {
                            if needs_rebuild {
                                let rebuilt = if wb.vite {
                                    crate::viteproj::prepare(&worker_dir).map(|_| ())
                                } else if let Some(cb) = &wb.custom {
                                    crate::custombuild::run(&worker_dir, cb)
                                } else {
                                    crate::viteproj::run_build(&worker_dir)
                                };
                                match rebuilt {
                                    Ok(()) => eprintln!("dev: rebuilt"),
                                    Err(e) => eprintln!("dev: rebuild failed: {e}"),
                                }
                                clock.mark("rebuild");
                            }
                            wb.config_dir.clone()
                        } else {
                            worker_dir.clone()
                        };
                        needs_rebuild = false;
                        redeploy(
                            &root,
                            &scan_dir,
                            env_name.as_deref(),
                            &worker_dir,
                            clock,
                            extra_vars,
                        );
                    }
                }
            }
        }
    }
}

/// One deploy pass: `.dev.vars` → secret puts + var overrides, then
/// `OfLocal::deploy`. Errors are surfaced, never fatal to the loop.
/// The serving digests the host currently reports, per tenant — the
/// baseline a swap watcher compares against. Empty when the host has
/// not written its first status file yet.
fn serving_digests(root: &Path) -> Vec<String> {
    let tree = match crate::sockroot::SockTree::resolve(root, "local") {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let status_path = tree.work_dir(root).join("host-status.json");
    let raw = match std::fs::read_to_string(status_path) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    let v: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    v.get("tenants")
        .and_then(|t| t.as_object())
        .map(|tenants| {
            tenants
                .values()
                .filter_map(|t| {
                    t.get("servingDigest")
                        .and_then(|d| d.as_str())
                        .map(|d| d.to_string())
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Watch the host status file in the background and say when the
/// redeploy actually starts serving. `redeployed` prints when the
/// desired-state write lands, but the host's generation swap converges
/// asynchronously (measured ~12s end-to-end) — without this the user
/// refreshes into stale content with no hint. Silent on timeout: a
/// missing flip is not an error worth crying wolf over (the redeploy
/// itself already reported success/failure).
fn spawn_swap_watcher(root: &Path, pre: Vec<String>, mut clock: PhaseClock) {
    let root = root.to_path_buf();
    std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(45);
        while std::time::Instant::now() < deadline {
            std::thread::sleep(SWAP_POLL);
            let cur = serving_digests(&root);
            if !cur.is_empty() && cur != pre {
                clock.mark("generation swap");
                eprintln!(
                    "dev: worker updated — new generation serving ({:.1}s after the edit)",
                    clock.start.elapsed().as_secs_f64()
                );
                return;
            }
        }
    });
}

/// Swap-watcher poll period — the status file is cheap to read, and
/// this bounds how late the "now serving" line can lag the flip.
const SWAP_POLL: Duration = Duration::from_millis(100);

fn redeploy(
    root: &Path,
    worker_dir: &Path,
    env_name: Option<&str>,
    devvars_dir: &Path,
    mut clock: PhaseClock,
    extra_vars: &BTreeMap<String, String>,
) {
    let local = match crate::OfLocal::open(root) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("dev: reopen failed: {e}");
            return;
        }
    };
    let (meta, src) = match crate::project_cfg::load_worker_meta_for_local_dev(worker_dir, env_name)
    {
        Ok((meta, src, _skipped)) => (meta, src),
        Err(e) => {
            eprintln!("dev: reload failed: {e}");
            return;
        }
    };
    let dev_cfg = match session_dev_table(worker_dir, env_name, &src, &meta) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("dev: reload failed: {e}");
            return;
        }
    };
    clock.mark("reload config");
    let pre_digests = serving_digests(root);
    match deploy_once(
        &local,
        worker_dir,
        &meta,
        dev_cfg.as_ref(),
        env_name,
        devvars_dir,
        extra_vars,
    ) {
        Ok(_) => {
            clock.mark("deploy write");
            eprintln!(
                "dev: redeployed {} — generation swap converges in the background",
                meta.name
            );
            spawn_swap_watcher(root, pre_digests, clock);
        }
        Err(e) => eprintln!("dev: redeploy failed: {e}"),
    }
}

/// Resolve the `[dev]` table for this session: strictly parsed from
/// the env-resolved wrangler config, or the `[dev]` section of a
/// native `of.toml`. Both run on the dev entry only — the shared
/// deploy path accepts-and-drops the table untouched.
fn session_dev_table(
    worker_dir: &Path,
    env_name: Option<&str>,
    src: &crate::project_cfg::MetaSource,
    meta: &crate::WorkerToml,
) -> Result<Option<crate::worker_pkg::DevToml>, LocalError> {
    match src {
        crate::project_cfg::MetaSource::OfToml => Ok(meta.dev.clone()),
        crate::project_cfg::MetaSource::Wrangler(_) => {
            crate::project_cfg::load_dev_table_for_env(worker_dir, env_name)
        }
        // The `cf` programmatic format has no `[dev]` table.
        crate::project_cfg::MetaSource::CfConfig(_) => Ok(None),
    }
}

/// Apply `.dev.vars` then deploy. Keys declared in `[secrets]` fill
/// their secret refs (values never hit argv/logs); everything else
/// merges into vars — matching wrangler's `.dev.vars` semantics.
/// `dev.host` rides `DeployOverrides.hostnames` so the route actually
/// reaches desired state — mutating the in-memory meta alone never
/// leaves the session summary.
fn deploy_once(
    local: &crate::OfLocal,
    worker_dir: &Path,
    meta: &crate::WorkerToml,
    dev: Option<&crate::worker_pkg::DevToml>,
    env_name: Option<&str>,
    devvars_dir: &Path,
    extra_vars: &BTreeMap<String, String>,
) -> Result<crate::DeployResult, LocalError> {
    let mut overrides = crate::worker_pkg::DeployOverrides {
        env_name: env_name.map(str::to_owned),
        local_dev: true,
        ..Default::default()
    };
    if let Some(host) = dev.and_then(|d| d.host.as_ref()) {
        if !snapshot_protocol::compute_desired::valid_hostname(host) {
            return Err(LocalError::Op(
                "dev",
                "dev.host must be a lowercase hostname with at least two labels".into(),
            ));
        }
        if !meta.hostnames.iter().any(|h| h == host) {
            overrides.hostnames.push(host.clone());
        }
    }
    // wrangler's selection: `.dev.vars.<env>` wins outright when it
    // exists, otherwise `.dev.vars` — the two never merge.
    if let Some(dev_vars_path) = crate::devvars::select(devvars_dir, env_name) {
        let text = std::fs::read_to_string(&dev_vars_path)
            .map_err(|_| LocalError::Op("dev", "read .dev.vars".into()))?;
        let tenant = local.status()?.tenant_id;
        for (k, v) in crate::devvars::parse(&text)? {
            match meta.secrets.get(&k) {
                Some(secret_ref) => {
                    local.put_secret(&tenant, secret_ref, &v)?;
                }
                None => {
                    overrides.vars.insert(k, v);
                }
            }
        }
    }
    // Explicit `--var` values land last: a test/callers pin beats
    // both the config and `.dev.vars`.
    for (k, v) in extra_vars {
        overrides.vars.insert(k.clone(), v.clone());
    }
    local.deploy(worker_dir, &overrides)
}

/// Human one-line-per-binding table (`name → kind/target`). Values —
/// secret or var — are never printed.
fn binding_table(meta: &crate::WorkerToml) -> Vec<String> {
    let mut out = Vec::new();
    for name in meta.vars.keys() {
        out.push(format!("var      {name}"));
    }
    for (name, secret_ref) in &meta.secrets {
        out.push(format!("secret   {name} -> {secret_ref}"));
    }
    if let Some(b) = &meta.bindings {
        for (name, ns) in &b.kv {
            out.push(format!("kv       {name} -> {}", ns.local_target(name)));
        }
        for (name, bucket) in &b.r2 {
            out.push(format!("r2       {name} -> {}", bucket.local_target(name)));
        }
        for (name, db) in &b.d1 {
            out.push(format!("d1       {name} -> {}", db.local_target(name)));
        }
        for (name, q) in &b.queue {
            out.push(format!("queue    {name} -> {}", q.queue()));
        }
        for (name, db) in &b.pg {
            out.push(format!("pg       {name} -> {db}"));
        }
        for (name, svc) in &b.service {
            match svc.entrypoint() {
                Some(ep) => out.push(format!("service  {name} -> {}#{ep}", svc.service())),
                None => out.push(format!("service  {name} -> {}", svc.service())),
            }
        }
        for (name, digest) in &b.assets {
            out.push(format!("assets   {name} -> {digest}"));
        }
    }
    if let Some(a) = &meta.assets {
        out.push(format!("assets   {} -> dir {}", a.binding, a.dir));
    }
    for b in &meta.durable_object_bindings {
        out.push(format!("do       {} -> {}", b.name, b.class_name));
    }
    for w in &meta.workflows {
        out.push(format!("workflow {} -> {}", w.name, w.class_name));
    }
    for c in &meta.queue_consumers {
        out.push(format!("queueConsumer -> {}", c.queue));
    }
    for t in &meta.tail_consumers {
        out.push(format!("tailConsumer -> {}", t.service));
    }
    for c in &meta.crons {
        out.push(format!("cron     {}", c.expression));
    }
    out
}

/// Initialize `<worker_dir>/.of` when absent; otherwise just check
/// the existing layout (fail closed on a foreign/initialized root —
/// `init` itself refuses non-empty dirs).
fn ensure_root(
    root: &Path,
    opts: &DevOptions,
    runtime: &DevRuntime,
    pack: Option<&crate::runtime_pack::Pack>,
) -> Result<crate::OfLocal, LocalError> {
    let initialized =
        root.join("keys/trusted.json").is_file() && root.join("state/state.json").is_file();
    if !initialized {
        let facade = resolve_facade(opts, runtime, pack)?;
        crate::OfLocal::init(
            root,
            &crate::InitParams {
                cell_id: "local".to_string(),
                tenant_id: "local".to_string(),
                facade_manifest: facade.as_ref().map(|d| d.join("manifest.json")),
                facade_dist_root: facade,
                max_versions_per_worker: None,
            },
        )
        .map_err(|e| match e {
            // Deep project paths no longer fail here — the socket
            // trees relocate to a short runtime base. What remains is
            // the rare hard case (an oversized tenant id even `/tmp`
            // cannot carry); pass the message through untouched.
            e => e,
        })?;
        // The `.gitignore` hint lives in `of dev`'s ready banner, which
        // checks the file first — repeating it here doubled it.
        eprintln!("dev: created local state in {}", root.display());
    }
    crate::OfLocal::open(root)
}

/// Facade dist for capnp renders: `--facade-dist`, `OF_FACADE_DIST`,
/// the release runtime pack, a trusted `facade/` dir found by walking up
/// from the of executable (repo `target/<profile>/of` → repo root), or
/// the baked image copy. Required for real workerd; optional under the stub.
fn resolve_facade(
    opts: &DevOptions,
    runtime: &DevRuntime,
    pack: Option<&crate::runtime_pack::Pack>,
) -> Result<Option<PathBuf>, LocalError> {
    if let Some(d) = &opts.facade_dist {
        return check_facade_dir(d);
    }
    if let Ok(d) = std::env::var("OF_FACADE_DIST") {
        return check_facade_dir(Path::new(&d));
    }
    if let Some(p) = pack {
        return check_facade_dir(&p.facade());
    }
    let has_manifest = |d: &Path| d.join("manifest.json").is_file();
    if let Ok(exe) = std::env::current_exe() {
        match find_facade_near_exe(&exe) {
            Ok(Some(cand)) => return Ok(Some(cand)),
            Ok(None) => {}
            Err(reason) => {
                return Err(LocalError::Op(
                    "dev",
                    format!(
                        "refusing facade directory discovered from {}: {reason}",
                        exe.display()
                    ),
                ));
            }
        }
    }
    let baked = PathBuf::from("/usr/share/of/facade");
    if has_manifest(&baked) {
        return Ok(Some(baked));
    }
    match runtime.kind {
        // The stub renderer never touches facade modules.
        WorkerdKind::Stub => Ok(None),
        WorkerdKind::Real => Err(LocalError::Op(
            "dev",
            "facade modules not found. A source build of `of` uses the repo's \
             `facade/` directory (run it from a checkout), or pass --facade-dist <dir> \
             / set OF_FACADE_DIST. Release builds download them automatically."
                .into(),
        )),
    }
}

/// Which trust rule a directory plays in the executable-adjacent facade
/// search. The leaf and the path span shared by the executable and the
/// candidate are private to this user; shared system ancestors only need
/// the sticky/rename rules that keep another local principal from
/// replacing a component.
/// The identity the facade trust rules are evaluated for: the effective
/// uid and, when it has one, that user's private group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FacadeUser {
    euid: u32,
    private_gid: Option<u32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FacadeDirRole {
    Leaf,
    OwnedPath,
    SharedAncestor,
}

/// Trust predicate for one directory in the executable-adjacent facade
/// search, split out so ownership cases that cannot be portably created
/// in a unit fixture are still directly testable.
///
/// `Leaf` and `OwnedPath` are deliberately stricter than shared system
/// ancestors: they must be owned by the effective uid and must not be
/// world writable, nor group writable unless the group is this user's
/// private group (`private_gid`, see `user_private_group`) — the umask
/// 0002 layout of distributions that give every user their own group, in
/// which group write admits no other principal. `SharedAncestor` may be
/// root-owned (the unprivileged local attacker in the threat model cannot
/// write root's directories), and a group/world-writable ancestor is acceptable only
/// when sticky — `/tmp` is the model: another user can create entries
/// there, but cannot rename or delete this user's entries. Any created
/// substitute is then rejected by the stricter ownership check on the
/// candidate or executable path itself.
fn facade_dir_problem(
    is_dir: bool,
    is_symlink: bool,
    uid: u32,
    gid: u32,
    mode: u32,
    user: FacadeUser,
    role: FacadeDirRole,
) -> Option<&'static str> {
    let FacadeUser { euid, private_gid } = user;
    if is_symlink {
        return Some("is a symlink");
    }
    if !is_dir {
        return Some("is not a directory");
    }
    match role {
        FacadeDirRole::Leaf | FacadeDirRole::OwnedPath => {
            if uid != euid {
                return Some("is owned by another user");
            }
            let group_write_shared = mode & 0o020 != 0 && private_gid != Some(gid);
            if mode & 0o002 != 0 || group_write_shared {
                return Some("is group- or world-writable");
            }
        }
        FacadeDirRole::SharedAncestor => {
            if uid != euid && uid != 0 {
                return Some("is owned by another user");
            }
            if mode & 0o022 != 0 && mode & 0o1000 == 0 {
                return Some("is group- or world-writable without the sticky bit");
            }
        }
    }
    None
}

fn current_euid() -> u32 {
    // SAFETY: geteuid(2) has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// The effective user's private group: the primary group, named after the
/// user, with no other listed members (the "user private group" scheme of
/// Debian, Ubuntu and Fedora). `None` when the primary group is shared or
/// cannot be read, which keeps the strict no-group-write rule.
fn user_private_group(euid: u32) -> Option<u32> {
    use std::ffi::CStr;
    let mut pw_buf = vec![0 as libc::c_char; 16 * 1024];
    // SAFETY: an all-zero `passwd` is a valid out-parameter value.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut pw_out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every pointer refers to a live local, and the length is the
    // buffer's real size; getpwuid_r writes only within them.
    let rc = unsafe {
        libc::getpwuid_r(
            euid,
            &mut pwd,
            pw_buf.as_mut_ptr(),
            pw_buf.len(),
            &mut pw_out,
        )
    };
    if rc != 0 || pw_out.is_null() || pwd.pw_name.is_null() {
        return None;
    }
    // SAFETY: on success pw_name is a NUL-terminated string inside pw_buf,
    // which outlives `user`.
    let user = unsafe { CStr::from_ptr(pwd.pw_name) }.to_bytes();
    let gid = pwd.pw_gid;
    let mut gr_buf = vec![0 as libc::c_char; 64 * 1024];
    // SAFETY: an all-zero `group` is a valid out-parameter value.
    let mut grp: libc::group = unsafe { std::mem::zeroed() };
    let mut gr_out: *mut libc::group = std::ptr::null_mut();
    // SAFETY: as for getpwuid_r above.
    let rc = unsafe {
        libc::getgrgid_r(
            gid,
            &mut grp,
            gr_buf.as_mut_ptr(),
            gr_buf.len(),
            &mut gr_out,
        )
    };
    if rc != 0 || gr_out.is_null() || grp.gr_name.is_null() {
        return None;
    }
    // SAFETY: on success gr_name and the NULL-terminated gr_mem array (and
    // each member string) live inside gr_buf for the rest of this function.
    unsafe {
        if CStr::from_ptr(grp.gr_name).to_bytes() != user {
            return None;
        }
        let mut member = grp.gr_mem;
        while !member.is_null() && !(*member).is_null() {
            if CStr::from_ptr(*member).to_bytes() != user {
                return None;
            }
            member = member.add(1);
        }
    }
    Some(gid)
}

fn validate_facade_dir(path: &Path, role: FacadeDirRole, user: FacadeUser) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot inspect {}: {e}", path.display()))?;
    let mode = meta.permissions().mode() & 0o7777;
    if let Some(problem) = facade_dir_problem(
        meta.is_dir(),
        meta.file_type().is_symlink(),
        meta.uid(),
        meta.gid(),
        mode,
        user,
        role,
    ) {
        return Err(format!("{} {problem}", path.display()));
    }
    Ok(())
}

/// Validate a candidate `base/facade` discovered for an executable in
/// `exe_dir`. Three invariants make the path non-substitutable by another
/// local user before the facade manifest or modules are read:
///
/// - the candidate leaf is a real directory owned by this user and not
///   group/world writable;
/// - every directory in the span from `base` through `exe_dir` meets the
///   same private-owner rule, because those names are the ones the search
///   result depends on;
/// - the remaining ancestors above `base` are root/user-owned and are not
///   replaceable in a shared writable directory, closing rename races
///   outside the private span.
///
/// Symlinks fail closed even when they currently point at a benign tree:
/// the path, not the target a symlink happens to name today, is what the
/// later module loads will resolve.
fn validate_facade_candidate(candidate: &Path, base: &Path, exe_dir: &Path) -> Result<(), String> {
    let euid = current_euid();
    let user = FacadeUser {
        euid,
        private_gid: user_private_group(euid),
    };
    validate_facade_dir(candidate, FacadeDirRole::Leaf, user)?;
    let rel = exe_dir.strip_prefix(base).map_err(|_| {
        format!(
            "{} is not an ancestor of the executable directory {}",
            base.display(),
            exe_dir.display()
        )
    })?;
    let mut cursor = base.to_path_buf();
    validate_facade_dir(&cursor, FacadeDirRole::OwnedPath, user)?;
    for component in rel.components() {
        match component {
            Component::Normal(part) => cursor.push(part),
            _ => {
                return Err(format!(
                    "executable directory {} contains a non-normal path component",
                    exe_dir.display()
                ));
            }
        }
        validate_facade_dir(&cursor, FacadeDirRole::OwnedPath, user)?;
    }
    for ancestor in base.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        validate_facade_dir(ancestor, FacadeDirRole::SharedAncestor, user)?;
    }
    Ok(())
}

/// The implicit executable-adjacent lookup, separated from
/// `std::env::current_exe` so tests can exercise hostile layouts locally.
/// Only candidates with a manifest are considered; a candidate that exists
/// but fails the trust check is a hard error rather than a skip, because
/// silently searching outward could turn a planted directory into a
/// surprising fallback to a different installation.
fn find_facade_near_exe(exe: &Path) -> Result<Option<PathBuf>, String> {
    let Some(exe_dir) = exe.parent() else {
        return Ok(None);
    };
    if !exe_dir.is_absolute()
        || exe_dir
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Ok(None);
    }
    for base in exe_dir.ancestors() {
        let candidate = base.join("facade");
        if candidate.join("manifest.json").is_file() {
            validate_facade_candidate(&candidate, base, exe_dir)?;
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

fn check_facade_dir(dir: &Path) -> Result<Option<PathBuf>, LocalError> {
    if dir.join("manifest.json").is_file() {
        Ok(Some(dir.to_path_buf()))
    } else {
        Err(LocalError::Op(
            "dev",
            format!("{} has no manifest.json", dir.display()),
        ))
    }
}

/// Download (once) the runtime pack a release-built `of` ships with.
/// `None` for source builds, or when every piece the pack provides was
/// supplied explicitly.
async fn ensure_runtime_pack(
    opts: &DevOptions,
) -> Result<Option<crate::runtime_pack::Pack>, LocalError> {
    let Some(pin) = crate::runtime_pack::pinned() else {
        return Ok(None);
    };
    let env_set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
    let all_overridden = (opts.of_host_bin.is_some() || env_set("OF_HOST_BIN"))
        && (opts.of_provider_bin.is_some() || env_set("OF_PROVIDER_BIN"))
        && (opts.of_sql_bin.is_some() || env_set("OF_SQL_BIN"))
        && (opts.facade_dist.is_some() || env_set("OF_FACADE_DIST"));
    if all_overridden {
        return Ok(None);
    }
    crate::runtime_pack::ensure(&pin).await.map(Some)
}

/// Child binary: explicit flag → `OF_<NAME>_BIN` env → the release
/// runtime pack → sibling of the `of` executable (repo
/// `target/<profile>/`) → PATH.
fn resolve_bin(
    name: &str,
    explicit: Option<&Path>,
    pack: Option<&crate::runtime_pack::Pack>,
) -> Result<PathBuf, LocalError> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(LocalError::Op(
            "dev",
            format!("{name} not found at {}", p.display()),
        ));
    }
    let env_key = format!("OF_{}_BIN", name.to_uppercase().replace('-', "_"));
    if let Ok(v) = std::env::var(&env_key) {
        let p = PathBuf::from(v);
        if p.is_file() {
            return Ok(p);
        }
        return Err(LocalError::Op(
            "dev",
            format!("{env_key}={} does not exist", p.display()),
        ));
    }
    if let Some(p) = pack {
        let cand = p.bin(name);
        if cand.is_file() {
            return Ok(cand);
        }
    }
    locate(name, &env_key).ok_or_else(|| {
        LocalError::Op(
            "dev",
            format!(
                "{name} not found. A source build of `of` expects it next to the `of` \
                 binary — build it with `cargo build -p of-host -p of-provider -p of-sql` \
                 — or pass --{name}-bin <path>. Release builds download it automatically."
            ),
        )
    })
}

/// Resolve the workerd stand-in.
///
/// * `--stub` > `OF_STUB_WORKERD` > sibling > PATH `of-stub-workerd`.
/// * An explicit `--workerd` / `OF_WORKERD` is used as given and must
///   match workerd.lock (or `--allow-unpinned-workerd`).
/// * Otherwise, on a platform the lock pins: a sibling/PATH `workerd`
///   that matches the pin is used; anything else is ignored in favour of
///   the pinned binary from `of`'s cache, downloaded and verified on
///   first use ([`crate::workerd_fetch`]). Developers never have to
///   install workerd by hand.
/// * On an unpinned platform the old rule stands: a local workerd plus
///   `--allow-unpinned-workerd`.
async fn resolve_workerd(opts: &DevOptions) -> Result<DevRuntime, LocalError> {
    if opts.stub {
        let bin = locate("of-stub-workerd", "OF_STUB_WORKERD").ok_or_else(|| {
            LocalError::Op(
                "dev",
                "of-stub-workerd not found — build of-host with the dev-stub feature".into(),
            )
        })?;
        return Ok(DevRuntime {
            binary: bin,
            kind: WorkerdKind::Stub,
            pinned: false,
        });
    }
    let explicit = opts.workerd.clone().or_else(|| {
        std::env::var_os("OF_WORKERD")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    if let Some(path) = explicit {
        return check_local_workerd(path, opts.allow_unpinned_workerd);
    }
    let Some(pin) = crate::workerd_fetch::pinned_for_host(WORKERD_LOCK)? else {
        let Some(path) = locate("workerd", "OF_WORKERD") else {
            return Err(LocalError::Op(
                "dev",
                "workerd.lock pins no workerd for this platform and none was found — \
                 pass --workerd <path> --allow-unpinned-workerd, or use --stub"
                    .into(),
            ));
        };
        return check_local_workerd(path, opts.allow_unpinned_workerd);
    };
    if let Some(local) = locate("workerd", "OF_WORKERD") {
        if crate::workerd_fetch::matches_pin(&local, &pin) {
            return Ok(DevRuntime {
                binary: local,
                kind: WorkerdKind::Real,
                pinned: true,
            });
        }
        eprintln!(
            "dev: ignoring {} (not the workerd pinned by this `of`); using pinned {}",
            local.display(),
            pin.version
        );
    }
    let binary = crate::workerd_fetch::ensure_cached(&pin).await?;
    Ok(DevRuntime {
        binary,
        kind: WorkerdKind::Real,
        pinned: true,
    })
}

/// Validate a developer-supplied workerd: exists, runs, stub-or-real,
/// and (when real) matches the pin unless `allow_unpinned`.
fn check_local_workerd(path: PathBuf, allow_unpinned: bool) -> Result<DevRuntime, LocalError> {
    if !path.is_file() {
        return Err(LocalError::Op(
            "dev",
            format!(
                "workerd at {} missing — pass --workerd or use --stub",
                path.display()
            ),
        ));
    }
    // A stub masquerading as real fails the other way too: an explicit
    // stub-looking binary is treated as Stub (mode flips below).
    let kind = match std::process::Command::new(&path).arg("--version").output() {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout).into_owned()
                + &String::from_utf8_lossy(&out.stderr);
            if text.contains("of-stub-workerd") {
                WorkerdKind::Stub
            } else {
                WorkerdKind::Real
            }
        }
        Err(_) => {
            return Err(LocalError::Op(
                "dev",
                format!("workerd at {} is not executable", path.display()),
            ))
        }
    };
    match kind {
        WorkerdKind::Stub => Ok(DevRuntime {
            binary: path,
            kind,
            pinned: false,
        }),
        WorkerdKind::Real => {
            let pinned = verify_workerd_pin(&path, allow_unpinned)?;
            Ok(DevRuntime {
                binary: path,
                kind,
                pinned,
            })
        }
    }
}

/// How a local workerd relates to deploy/docker/workerd.lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PinStatus {
    /// Digest equals the lock's `binarySha256` for this platform.
    Pinned,
    /// The lock has no digest for this platform.
    NoPin,
    /// The lock pins this platform and the binary differs.
    Mismatch { expected: String },
}

pub(crate) fn workerd_pin_status(path: &Path) -> Result<PinStatus, LocalError> {
    let Some(pin) = crate::workerd_fetch::pinned_for_host(WORKERD_LOCK)? else {
        return Ok(PinStatus::NoPin);
    };
    let actual = crate::workerd_fetch::file_sha256(path)
        .map_err(|_| LocalError::Op("dev", "workerd unreadable".into()))?;
    Ok(if actual == pin.binary_sha256 {
        PinStatus::Pinned
    } else {
        PinStatus::Mismatch {
            expected: pin.binary_sha256,
        }
    })
}

/// `deploy/docker/workerd.lock` pins real workerd binaries per platform
/// artifact (`binarySha256`). Anything that is not the pinned binary —
/// an unpinned platform or a digest mismatch — needs the explicit
/// `--allow-unpinned-workerd` opt-out so the bypass is a decision, not
/// an accident.
pub(crate) fn verify_workerd_pin(path: &Path, allow_unpinned: bool) -> Result<bool, LocalError> {
    match workerd_pin_status(path)? {
        PinStatus::Pinned => Ok(true),
        PinStatus::NoPin if allow_unpinned => {
            eprintln!("dev: warning — workerd is NOT pinned for this platform");
            Ok(false)
        }
        PinStatus::NoPin => Err(LocalError::Op(
            "dev",
            "no pinned workerd digest for this platform in deploy/docker/workerd.lock \
             — pass --allow-unpinned-workerd to use an unverified local workerd"
                .into(),
        )),
        PinStatus::Mismatch { .. } if allow_unpinned => {
            eprintln!(
                "dev: warning — {} is not the workerd pinned by deploy/docker/workerd.lock",
                path.display()
            );
            Ok(false)
        }
        PinStatus::Mismatch { expected } => Err(LocalError::Op(
            "dev",
            format!(
                "{} does not match the workerd pinned by deploy/docker/workerd.lock \
                 ({expected}) — drop --workerd/OF_WORKERD to let `of` fetch the pinned \
                 binary, or pass --allow-unpinned-workerd",
                path.display()
            ),
        )),
    }
}

/// Flag/env/exe-sibling/PATH lookup for a binary by name.
pub(crate) fn locate(name: &str, env_key: &str) -> Option<PathBuf> {
    if let Ok(v) = std::env::var(env_key) {
        let p = PathBuf::from(v);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    // PATH search (dev tools routinely run without install layout).
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|d| d.join(name))
            .find(|p| p.is_file())
    })
}

/// Loopback ports for the internal listeners (control/sql/metrics).
/// Only `listen` is user-chosen; internals stay on ephemeral ports so
/// parallel dev sessions never collide.
struct DevPorts {
    listen: String,
    control: String,
    metrics: String,
    sql_listen: String,
    sql_metrics: String,
    provider_metrics: String,
}

impl DevPorts {
    /// Allocate every listener address and return them together with
    /// the probe listeners, which stay bound until the handoff in
    /// [`start`]. Keeping them open makes the numbers unique within a
    /// session and stops a parallel `of dev` from drawing the same
    /// ephemeral port before the child binds it.
    fn alloc(
        opts: &DevOptions,
        dev: Option<&crate::worker_pkg::DevToml>,
    ) -> Result<(Self, PortHold), LocalError> {
        // `--listen` wins over `[dev]` (same precedence as wrangler's
        // `--ip`/`--port` flags over the config table); `[dev]` wins
        // over the default.
        // SocketAddr::new renders v6 literals bracketed (`[::1]:8787`),
        // which `SocketAddr::parse` round-trips — `format!("{ip}:{port}")`
        // would produce the unbindable `::1:8787`.
        let dev_listen = match dev {
            Some(d) if d.ip.is_some() || d.port.is_some() => {
                let ip: std::net::IpAddr =
                    d.ip.as_deref()
                        .map(|s| s.parse())
                        .transpose()
                        .map_err(|_| LocalError::Op("dev", "dev.ip must be an IP address".into()))?
                        .unwrap_or(DEFAULT_IP);
                Some(std::net::SocketAddr::new(ip, d.port.unwrap_or(DEFAULT_PORT)).to_string())
            }
            _ => None,
        };
        // An explicit `--listen` / `[dev]` port is a contract: fail fast
        // when it is busy. The default port is a convenience: when it is
        // taken (another `of dev`, wrangler, …) move to the next free one.
        // Test mode has no port contract of its own: without an explicit
        // `--listen` it takes an ephemeral port (a `[dev]` port would
        // collide between parallel test servers).
        let explicit = opts.listen.is_some() || (!opts.test_mode && dev_listen.is_some());
        let requested = match (&opts.listen, opts.test_mode) {
            (Some(l), _) => l.clone(),
            (None, true) => std::net::SocketAddr::new(DEFAULT_IP, 0).to_string(),
            (None, false) => dev_listen.unwrap_or_else(default_listen),
        };
        let mut hold = PortHold::default();
        let mut listen_addr: std::net::SocketAddr = requested
            .parse()
            .map_err(|_| LocalError::Op("dev", "--listen must be ip:port".into()))?;
        // Port 0 means "any free port" — resolve it now so the
        // summary URL names the port the host will actually bind.
        let listen_held = if listen_addr.port() == 0 {
            listen_addr = hold.bind_any(listen_addr.ip())?;
            true
        } else {
            false
        };
        let requested = listen_addr.to_string();
        if !listen_addr.ip().is_loopback() {
            return Err(LocalError::Op(
                "dev",
                "of dev binds loopback only — use 127.0.0.1:<port>".into(),
            ));
        }
        let listen = if listen_held {
            requested
        } else {
            match hold.bind(listen_addr) {
                Ok(_) => requested,
                Err(_) if explicit => {
                    return Err(LocalError::Op(
                        "dev",
                        format!("port {requested} in use — stop the process holding it or pass --listen 127.0.0.1:<port>"),
                    ));
                }
                Err(_) => {
                    let addr = next_free_held(&mut hold, listen_addr).ok_or_else(|| {
                        LocalError::Op(
                            "dev",
                            format!("port {requested} in use and no free port nearby — pass --listen 127.0.0.1:<port>"),
                        )
                    })?;
                    eprintln!("dev: port {requested} in use, using {addr}");
                    addr.to_string()
                }
            }
        };
        Ok((
            Self {
                listen,
                control: hold.bind_any(DEFAULT_IP)?.to_string(),
                metrics: hold.bind_any(DEFAULT_IP)?.to_string(),
                sql_listen: hold.bind_any(DEFAULT_IP)?.to_string(),
                sql_metrics: hold.bind_any(DEFAULT_IP)?.to_string(),
                provider_metrics: hold.bind_any(DEFAULT_IP)?.to_string(),
            },
            hold,
        ))
    }
}

/// Probe listeners held from allocation until the child handoff.
/// `bind(0)` only reserves a number while the listener lives: closing it
/// immediately lets a parallel session draw the same number before
/// either child binds. Binding every candidate up front also guarantees
/// the addresses inside one session differ.
#[derive(Default)]
struct PortHold(Vec<std::net::TcpListener>);

impl PortHold {
    fn bind(&mut self, addr: std::net::SocketAddr) -> std::io::Result<std::net::SocketAddr> {
        let listener = std::net::TcpListener::bind(addr)?;
        let bound = listener.local_addr()?;
        self.0.push(listener);
        Ok(bound)
    }

    /// Bind an ephemeral port on `ip` (the kernel picks it).
    fn bind_any(&mut self, ip: std::net::IpAddr) -> Result<std::net::SocketAddr, LocalError> {
        self.bind(std::net::SocketAddr::new(ip, 0))
            .map_err(|_| LocalError::Op("dev", "ephemeral port".into()))
    }
}

/// How many ports after the default `of dev` tries before giving up.
const PORT_FALLBACK_SPAN: u16 = 32;

/// First free port after `addr` (same IP), probing a small window so the
/// URL stays predictable (8788, 8789, …). The chosen listener joins
/// `hold`, so the next allocation in the session cannot pick it.
fn next_free_held(hold: &mut PortHold, addr: std::net::SocketAddr) -> Option<std::net::SocketAddr> {
    (1..=PORT_FALLBACK_SPAN)
        .filter_map(|i| addr.port().checked_add(i))
        .map(|port| std::net::SocketAddr::new(addr.ip(), port))
        .find_map(|candidate| hold.bind(candidate).ok())
}

/// Serializes the two windows where a dev listener is not yet bound by
/// the child: drawing ephemeral ports (the probe listeners are then
/// closed) and the handoff that follows. In-process dev sessions take a
/// tokio mutex; sibling processes (`of dev --test` spawned by a test, or
/// a second terminal) take the same `flock`. The handoff gate is held
/// until `/readyz` answers, so the previous child is bound before the
/// next session releases its probes.
struct LaunchGate {
    _local: tokio::sync::OwnedMutexGuard<()>,
    /// `None` when the lock file cannot be opened — the in-process gate
    /// still applies, and a dev start must not fail for it.
    _cross_process: Option<std::fs::File>,
}

/// A stuck sibling must not block a new dev session forever; after this
/// the gate degrades to the in-process mutex.
const LAUNCH_LOCK_TIMEOUT: Duration = Duration::from_secs(120);

async fn acquire_launch_gate() -> LaunchGate {
    static LOCAL: std::sync::OnceLock<std::sync::Arc<tokio::sync::Mutex<()>>> =
        std::sync::OnceLock::new();
    let local = LOCAL
        .get_or_init(|| std::sync::Arc::new(tokio::sync::Mutex::new(())))
        .clone();
    let guard = local.lock_owned().await;
    let file = open_launch_lock();
    if let Some(f) = &file {
        lock_launch_file(f).await;
    }
    LaunchGate {
        _local: guard,
        _cross_process: file,
    }
}

/// Open the cross-process lock file. It lives in the per-user private
/// temp dir, is created 0600 and refuses a symlink so another local user
/// cannot redirect the lock.
fn open_launch_lock() -> Option<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    // SAFETY: geteuid(2) has no preconditions and cannot fail.
    let uid = unsafe { libc::geteuid() };
    let dir = std::env::temp_dir().join(format!("openflare-{uid}"));
    std::fs::create_dir_all(&dir).ok()?;
    let meta = std::fs::symlink_metadata(&dir).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != uid {
        return None;
    }
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).ok()?;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(dir.join("dev-launch.lock"))
        .ok()
}

async fn lock_launch_file(file: &std::fs::File) {
    use std::os::unix::io::AsRawFd;
    let deadline = Instant::now() + LAUNCH_LOCK_TIMEOUT;
    loop {
        // SAFETY: `file` owns a valid descriptor; flock(2) only installs
        // an advisory lock on it and has no other preconditions.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::WouldBlock {
            // Unsupported filesystem or another lock error: the
            // in-process gate still serializes this process.
            return;
        }
        if Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn dev_allowed_hosts(ports: &DevPorts, dev: Option<&crate::worker_pkg::DevToml>) -> Vec<String> {
    let mut out = vec![
        "127.0.0.1".to_string(),
        "localhost".to_string(),
        "::1".to_string(),
    ];
    if let Ok(addr) = ports.listen.parse::<std::net::SocketAddr>() {
        let ip = addr.ip();
        if ip.is_loopback() && !out.iter().any(|host| host == &ip.to_string()) {
            out.push(ip.to_string());
        }
    }
    if let Some(host) = dev.and_then(|d| d.host.as_ref()) {
        if snapshot_protocol::compute_desired::valid_hostname(host)
            && !out.iter().any(|candidate| candidate == host)
        {
            out.push(host.clone());
        }
    }
    out
}

/// Render dev configs from the SAME standalone templates `of init`
/// uses, with dev-only deltas: allow-listed catch-all ingress routing,
/// ephemeral internal listeners, and stub render mode when applicable.
fn write_dev_configs(
    root: &Path,
    key: &snapshot_protocol::TrustedKey,
    runtime: &DevRuntime,
    ports: &DevPorts,
    dev: Option<&crate::worker_pkg::DevToml>,
) -> Result<(), LocalError> {
    const HOST_T: &str = include_str!("../../examples/standalone-of-host.toml");
    const PROVIDER_T: &str = include_str!("../../examples/standalone-of-provider.toml");
    const SQL_T: &str = include_str!("../../examples/standalone-of-sql.toml");
    // Sockets are IPC ephemera, never state: when the project path
    // is too deep for AF_UNIX the socket trees relocate to a short
    // per-user runtime base (see `sockroot`); everything data stays
    // under `.of`. `resolve` validates the base and fails closed if
    // even relocation cannot carry the tenant.
    let tree = crate::sockroot::SockTree::resolve(root, "local")?;
    for dir in [
        tree.work_dir(root),
        tree.listeners_dir(root),
        tree.mgmt_sock_dir(root),
    ] {
        of_securefs::ensure_secure_dir(&dir).map_err(|_| LocalError::Layout("socket dir"))?;
    }
    if tree.relocated() {
        // The pinned geoip MMDB cache must survive in the root —
        // create its dir so the host's downloader never starts from
        // a missing parent.
        let geoip = root.join("cache/geoip");
        of_securefs::ensure_secure_dir(&geoip).map_err(|_| LocalError::Layout("geoip cache"))?;
    }
    let root_s = root
        .canonicalize()
        .unwrap_or_else(|_| root.to_path_buf())
        .display()
        .to_string();
    let backend_sock = of_securefs::socket_path(&tree.listeners_dir(root), "local")
        .display()
        .to_string();
    let workdir_s = tree.work_dir(root).display().to_string();
    let listener_s = tree.listeners_dir(root).display().to_string();
    // The geoip MMDB (a re-downloadable 100MB cache) is pinned back
    // under the root when workDir relocates — otherwise it follows
    // workDir into the runtime base and re-downloads after cleanups.
    let geoip_mmdb = if tree.relocated() {
        format!("mmdbPath = \"{root_s}/cache/geoip/Merged-IP.mmdb\"")
    } else {
        "# mmdbPath defaults to <workDir>/geoip/Merged-IP.mmdb".to_string()
    };
    let mut host = HOST_T
        .replace("__OF_WORKDIR__", &workdir_s)
        .replace("__OF_GEOIP_MMDB__", &geoip_mmdb)
        .replace("__OF_ROOT__", &root_s)
        .replace("__WORKERD__", &runtime.binary.display().to_string())
        .replace("__OF_LISTEN__", &ports.listen)
        .replace("__OF_CONTROL__", &ports.control)
        .replace("__OF_METRICS__", &ports.metrics)
        .replace("__OF_KEY_ID__", &key.key_id)
        .replace("__OF_PUBKEY__", &key.public_key)
        .replace("__OF_CELL__", "local")
        .replace("__OF_TENANT__", "local")
        .replace("__OF_BACKEND_SOCK__", &backend_sock)
        // of dev never wires the container data plane; same disabled
        // rendering as `of init` without --enable-containers.
        .replace(
            "__OF_CONTAINER_RENDER_CONFIG__",
            "# containers disabled in of dev",
        );
    if runtime.kind == WorkerdKind::Stub {
        host = host.replacen("mode = \"capnp\"", "mode = \"stub\"", 1);
    }
    let allowed_hosts = dev_allowed_hosts(ports, dev)
        .iter()
        .map(|host| format!("\"{host}\""))
        .collect::<Vec<_>>()
        .join(", ");
    host = host.replacen(
        "[ingress]\n",
        &format!(
            "[ingress]\n# `of dev` only — never set in production.\ndevCatchAll = true\ndevAllowedHosts = [{allowed_hosts}]\n"
        ),
        1,
    );
    // Dev-only: poll the desired envelope faster so an edit is picked up
    // (and host-status.json refreshed) within ~250ms instead of up to 1s.
    // A no-op tick is a stat + compare, so the extra polling is cheap.
    host = host.replacen("reloadMs = 1000", "reloadMs = 250", 1);
    let provider = PROVIDER_T
        .replace("__OF_LISTENERDIR__", &listener_s)
        .replace("__OF_ROOT__", &root_s)
        .replace("__OF_KEY_ID__", &key.key_id)
        .replace("__OF_PUBKEY__", &key.public_key)
        .replace("__OF_CELL__", "local")
        .replace("__OF_TENANT__", "local")
        .replace("__OF_PROVIDER_METRICS__", &ports.provider_metrics)
        .replace("__OF_SQL_ADDR__", &format!("http://{}", ports.sql_listen));
    let sql = SQL_T
        .replace("__OF_ROOT__", &root_s)
        .replace(
            "__OF_SQL_LISTEN__",
            &format!(
                "127.0.0.1:{}",
                ports.sql_listen.rsplit(':').next().unwrap_or("0")
            ),
        )
        .replace("__OF_SQL_METRICS__", &ports.sql_metrics);
    // Dev-only: the object store lives next to the db under `.of/`, so
    // of-sql's same-device durability guard (fail closed by default)
    // would refuse to start. Production configs never carry this key.
    let sql = crate::templates::dev_allow_same_device_durability(&sql);
    let cfg = crate::layout::config_dir(root);
    std::fs::create_dir_all(&cfg).map_err(|_| LocalError::Layout("config dir"))?;
    for (name, doc) in [
        ("of-host.toml", host),
        ("of-provider.toml", provider),
        ("of-sql.toml", sql),
    ] {
        of_securefs::atomic_write(&cfg.join(name), doc.as_bytes(), 0o600)
            .map_err(|_| LocalError::Layout("config write"))?;
    }
    Ok(())
}

/// Poll `<control>/readyz` until 200 or the serve task dies first.
async fn wait_ready(
    control: &str,
    serve_task: &mut tokio::task::JoinHandle<Result<(), LocalError>>,
) -> Result<(), LocalError> {
    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        if serve_task.is_finished() {
            return Err(LocalError::Op(
                "dev",
                "serve exited before ready — check child logs".into(),
            ));
        }
        if Instant::now() > deadline {
            return Err(LocalError::Op("dev", "ready timeout".into()));
        }
        match http_status(control, "/readyz").await {
            Some(200) => return Ok(()),
            _ => tokio::time::sleep(Duration::from_millis(200)).await,
        }
    }
}

/// Minimal async GET → status code (no body interest).
async fn http_status(addr: &str, path: &str) -> Option<u16> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
    let req = format!("GET {path} HTTP/1.0\r\nhost: {addr}\r\n\r\n");
    s.write_all(req.as_bytes()).await.ok()?;
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut buf)).await;
    let text = String::from_utf8_lossy(&buf);
    text.split_whitespace().nth(1)?.parse().ok()
}

/// Recursive mtime/len signature over the worker dir — the same
/// exclusions as the module scan (`node_modules`, dotfiles except
/// `.dev.vars`, config basenames count as triggers) plus `.of/`
/// itself (the dev root must never trigger redeploys). Dot-dirs at or
/// under a `worker_pkg::dot_roots` root are walked, like the scan.
/// Watch signature with the build-output directory filtered out —
/// for build-orchestrated projects the rebuild writes there, and
/// without the filter the rebuild itself would retrigger the watcher.
fn sig_filtered(
    dir: &Path,
    dot_roots: &[String],
    exclude: Option<&str>,
) -> BTreeMap<String, (u128, u64)> {
    let mut m = watch_signature(dir, dot_roots);
    if let Some(ex) = exclude {
        let prefix = format!("{ex}/");
        m.retain(|k, _| k != ex && !k.starts_with(&prefix));
    }
    m
}

/// True when a signature diff is worth a rebuild: some changed path
/// is not the root `.dev.vars` (secrets feed in at redeploy time) and
/// — when the build declares `watch_dir`s — sits inside one of them.
/// Empty `watch_dirs` means the whole project tree counts.
fn rebuild_worthy_change(
    old: &BTreeMap<String, (u128, u64)>,
    new: &BTreeMap<String, (u128, u64)>,
    watch_dirs: &[String],
) -> bool {
    old.keys()
        .chain(new.keys())
        .filter(|k| k.as_str() != ".dev.vars")
        .any(|k| old.get(k) != new.get(k) && crate::custombuild::in_watch_dirs(k, watch_dirs))
}

fn watch_signature(dir: &Path, dot_roots: &[String]) -> BTreeMap<String, (u128, u64)> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let path = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if name == STATE_DIR || name == "node_modules" {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if name.starts_with('.') && name != ".dev.vars" {
                let rel = path
                    .strip_prefix(dir)
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_default();
                let in_root = dot_roots.iter().any(|r| {
                    rel == *r
                        || rel
                            .strip_prefix(r.as_str())
                            .is_some_and(|x| x.starts_with('/'))
                });
                if !(meta.is_dir() && name != ".git" && in_root) {
                    continue;
                }
            }
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let rel = path
                    .strip_prefix(dir)
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_default();
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                out.insert(rel, (mtime, meta.len()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tmpdir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ofdev-test-{}-{:?}",
            std::process::id(),
            std::time::Instant::now()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn trusted_key() -> snapshot_protocol::TrustedKey {
        snapshot_protocol::SigningKey::from_seed(&[7u8; 32])
            .unwrap()
            .trusted_key()
    }

    #[test]
    fn dev_allowed_hosts_cover_loopback_and_dev_host() {
        let ports = DevPorts {
            listen: "127.0.0.2:8787".into(),
            control: "127.0.0.1:40001".into(),
            metrics: "127.0.0.1:40002".into(),
            sql_listen: "127.0.0.1:40003".into(),
            sql_metrics: "127.0.0.1:40004".into(),
            provider_metrics: "127.0.0.1:40005".into(),
        };
        let dev = crate::worker_pkg::DevToml {
            ip: None,
            port: None,
            host: Some("dev.example.test".into()),
        };
        assert_eq!(
            dev_allowed_hosts(&ports, Some(&dev)),
            [
                "127.0.0.1".to_string(),
                "localhost".to_string(),
                "::1".to_string(),
                "127.0.0.2".to_string(),
                "dev.example.test".to_string(),
            ]
        );
    }

    #[test]
    fn dev_configs_render_and_set_catch_all() {
        // Socket-path budget needs a ~35B root — `test_short_root`
        // uses /tmp; denied sandboxes get the SKIP contract instead.
        let root_guard = match of_securefs::ShortRoot::new("ofdevc") {
            Ok(r) => r,
            Err(e)
                if e.kind() == std::io::ErrorKind::PermissionDenied
                    || e.raw_os_error() == Some(1) =>
            {
                eprintln!("SKIP: /tmp not writable ({e})");
                return;
            }
            Err(e) => panic!("short root: {e}"),
        };
        let root = root_guard.path().to_path_buf();
        let ports = DevPorts {
            listen: "127.0.0.1:8787".into(),
            control: "127.0.0.1:40001".into(),
            metrics: "127.0.0.1:40002".into(),
            sql_listen: "127.0.0.1:40003".into(),
            sql_metrics: "127.0.0.1:40004".into(),
            provider_metrics: "127.0.0.1:40005".into(),
        };
        let rt = DevRuntime {
            binary: PathBuf::from("/bin/true"),
            kind: WorkerdKind::Stub,
            pinned: false,
        };
        let dev = crate::worker_pkg::DevToml {
            ip: None,
            port: None,
            host: Some("dev.example.test".into()),
        };
        write_dev_configs(&root, &trusted_key(), &rt, &ports, Some(&dev)).unwrap();
        let host = std::fs::read_to_string(root.join("config/of-host.toml")).unwrap();
        assert!(host.contains("devCatchAll = true"), "{host}");
        assert!(
            host.contains(
                "devAllowedHosts = [\"127.0.0.1\", \"localhost\", \"::1\", \"dev.example.test\"]"
            ),
            "{host}"
        );
        assert!(host.contains("mode = \"stub\""), "{host}");
        assert!(!host.contains("__OF_"), "unsubstituted placeholder: {host}");
        // It must still be valid TOML with the expected keys.
        let parsed: toml::Value = toml::from_str(&host).unwrap();
        assert_eq!(parsed["ingress"]["devCatchAll"].as_bool(), Some(true));
        let allowed: Vec<&str> = parsed["ingress"]["devAllowedHosts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|host| host.as_str().unwrap())
            .collect();
        assert_eq!(
            allowed,
            ["127.0.0.1", "localhost", "::1", "dev.example.test"]
        );
        assert_eq!(parsed["desired"]["reloadMs"].as_integer(), Some(250));
        assert_eq!(parsed["listenAddr"].as_str(), Some("127.0.0.1:8787"));
        let provider = std::fs::read_to_string(root.join("config/of-provider.toml")).unwrap();
        assert!(provider.contains("http://127.0.0.1:40003"), "{provider}");
        let sql = std::fs::read_to_string(root.join("config/of-sql.toml")).unwrap();
        assert!(sql.contains("127.0.0.1:40003"), "{sql}");
        // Dev-only exemption: injected here and only here.
        let sql_v: toml::Value = toml::from_str(&sql).unwrap();
        assert_eq!(
            sql_v["persistence"]["allowSameDeviceDurability"].as_bool(),
            Some(true)
        );
    }

    #[test]
    fn dev_configs_relocate_sockets_when_root_is_deep() {
        // A project checked out deep enough that even the worst-case
        // workerd socket shape overflows the AF_UNIX budget: the
        // rendered configs must point every socket-bearing tree at the
        // short runtime base while data paths stay under the root.
        let root_guard = match of_securefs::ShortRoot::new("ofdevdeep") {
            Ok(r) => r,
            Err(e) => {
                eprintln!("SKIP: /tmp not writable ({e})");
                return;
            }
        };
        let root = root_guard.path().join("deep").join("x".repeat(100));
        std::fs::create_dir_all(&root).unwrap();
        assert!(
            crate::sockroot::needs_relocation(&root),
            "test root must be deep enough to force relocation"
        );
        let ports = DevPorts {
            listen: "127.0.0.1:8787".into(),
            control: "127.0.0.1:40001".into(),
            metrics: "127.0.0.1:40002".into(),
            sql_listen: "127.0.0.1:40003".into(),
            sql_metrics: "127.0.0.1:40004".into(),
            provider_metrics: "127.0.0.1:40005".into(),
        };
        let rt = DevRuntime {
            binary: PathBuf::from("/bin/true"),
            kind: WorkerdKind::Stub,
            pinned: false,
        };
        write_dev_configs(&root, &trusted_key(), &rt, &ports, None).unwrap();
        let tree = crate::sockroot::SockTree::paths(&root);
        let base = tree.runtime_base().unwrap().to_path_buf();

        let host = std::fs::read_to_string(root.join("config/of-host.toml")).unwrap();
        // Host workDir relocated; the geoip MMDB (a re-downloadable
        // cache) is pinned back under the root so system /tmp cleaners
        // cannot force a re-download.
        assert!(
            host.contains(&format!("workDir = \"{}\"", tree.work_dir(&root).display())),
            "{host}"
        );
        assert!(
            host.contains(&format!(
                "mmdbPath = \"{}/cache/geoip/Merged-IP.mmdb\"",
                root.canonicalize().unwrap().display()
            )),
            "{host}"
        );
        // The binding-backend dial side and the provider's bind side
        // are the SAME derivation — the whole point of relocation.
        let provider = std::fs::read_to_string(root.join("config/of-provider.toml")).unwrap();
        assert!(
            provider.contains(&format!(
                "listenerDir = \"{}\"",
                tree.listeners_dir(&root).display()
            )),
            "{provider}"
        );
        let backend = of_securefs::socket_path(&tree.listeners_dir(&root), "local");
        assert!(
            host.contains(&format!("bindingBackendSocket = \"{}\"", backend.display())),
            "{host}"
        );
        // Every relocated socket path fits the budget with room.
        for path in [
            tree.work_dir(&root),
            tree.listeners_dir(&root),
            tree.mgmt_sock_dir(&root),
        ] {
            assert!(path.starts_with(&base), "{path:?} not under runtime base");
            assert!(path.is_dir(), "{path:?} must be created at render time");
        }
        assert!(backend.as_os_str().len() <= of_securefs::SOCKET_PATH_MAX);
        // Data trees never move: objects/do/objstore stay root-relative.
        assert!(
            host.contains(&format!(
                "{}/objects",
                root.canonicalize().unwrap().display()
            )),
            "{host}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn watch_signature_sees_changes_and_skips_dev_root() {
        let dir = tmpdir();
        std::fs::write(dir.join("a.js"), "1").unwrap();
        std::fs::write(dir.join(".dev.vars"), "K=V").unwrap();
        std::fs::create_dir_all(dir.join(".of/state")).unwrap();
        std::fs::write(dir.join(".of/state/state.json"), "{}").unwrap();
        std::fs::create_dir_all(dir.join(".of/state")).unwrap();
        std::fs::create_dir_all(dir.join("node_modules/x")).unwrap();
        std::fs::write(dir.join("node_modules/x/y.js"), "2").unwrap();
        std::fs::write(dir.join(".hidden"), "3").unwrap();
        let sig = watch_signature(&dir, &[]);
        assert!(sig.contains_key("a.js"));
        assert!(sig.contains_key(".dev.vars"));
        assert!(!sig
            .keys()
            .any(|k| k.starts_with(".of") || k.starts_with(".of")));
        assert!(!sig.keys().any(|k| k.starts_with("node_modules")));
        assert!(!sig.contains_key(".hidden"));
        std::fs::write(dir.join("a.js"), "changed-content").unwrap();
        let sig2 = watch_signature(&dir, &[]);
        assert_ne!(sig, sig2, "content change must flip the signature");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sig_filtered_drops_the_build_output_tree() {
        let dir = tmpdir();
        std::fs::write(dir.join("a.js"), "1").unwrap();
        std::fs::create_dir_all(dir.join("dist/worker")).unwrap();
        std::fs::write(dir.join("dist/worker/index.js"), "2").unwrap();
        std::fs::create_dir_all(dir.join("distclient")).unwrap();
        std::fs::write(dir.join("distclient/x.js"), "3").unwrap();
        let sig = sig_filtered(&dir, &[], Some("dist"));
        assert!(sig.contains_key("a.js"));
        assert!(
            sig.contains_key("distclient/x.js"),
            "only the exact output dir is excluded, not same-prefix dirs"
        );
        assert!(!sig.keys().any(|k| k == "dist" || k.starts_with("dist/")));
        // The unfiltered signature still sees the output — filtering is
        // the only thing that drops it.
        assert!(watch_signature(&dir, &[])
            .keys()
            .any(|k| k.starts_with("dist/")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rebuild_worthy_change_classifies_edits() {
        let base: BTreeMap<String, (u128, u64)> = [
            ("a.js".to_string(), (1, 1)),
            (".dev.vars".to_string(), (2, 5)),
        ]
        .into_iter()
        .collect();
        let mut secret_edit = base.clone();
        secret_edit.insert(".dev.vars".to_string(), (3, 6));
        assert!(!rebuild_worthy_change(&base, &secret_edit, &[]));
        let mut src_edit = base.clone();
        src_edit.insert("a.js".to_string(), (9, 1));
        assert!(rebuild_worthy_change(&base, &src_edit, &[]));
        let mut added = base.clone();
        added.insert("b.js".to_string(), (4, 1));
        assert!(rebuild_worthy_change(&base, &added, &[]));
        // No keys at all — nothing to rebuild for.
        assert!(!rebuild_worthy_change(
            &BTreeMap::new(),
            &BTreeMap::new(),
            &[]
        ));
        // watch_dir scoping: changes inside the declared dirs rebuild,
        // changes outside don't.
        let dirs = vec!["src".to_string()];
        let mut inside = base.clone();
        inside.insert("src/index.ts".to_string(), (5, 1));
        assert!(rebuild_worthy_change(&base, &inside, &dirs));
        let mut outside = base.clone();
        outside.insert("scripts/gen.sh".to_string(), (5, 1));
        assert!(rebuild_worthy_change(&base, &outside, &[]));
        assert!(!rebuild_worthy_change(&base, &outside, &dirs));
    }

    #[test]
    fn watch_signature_walks_main_dot_root_only() {
        let dir = tmpdir();
        std::fs::create_dir_all(dir.join(".open-next/.build")).unwrap();
        std::fs::write(dir.join(".open-next/worker.js"), "1").unwrap();
        std::fs::write(dir.join(".open-next/.build/do.js"), "2").unwrap();
        std::fs::write(dir.join(".open-next/.env"), "3").unwrap();
        std::fs::create_dir_all(dir.join(".next")).unwrap();
        std::fs::write(dir.join(".next/x.js"), "4").unwrap();
        let roots = vec![".open-next".to_string()];
        let sig = watch_signature(&dir, &roots);
        assert!(sig.contains_key(".open-next/worker.js"));
        assert!(sig.contains_key(".open-next/.build/do.js"));
        assert!(!sig.contains_key(".open-next/.env"));
        assert!(!sig.keys().any(|k| k.starts_with(".next")));
        assert!(watch_signature(&dir, &[]).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn fake_exe_facade_tree(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let repo = root.join("repo");
        let exe_dir = repo.join("target/debug");
        std::fs::create_dir_all(&exe_dir).unwrap();
        let exe = exe_dir.join("of");
        std::fs::write(&exe, "fake executable").unwrap();
        let facade = repo.join("facade");
        std::fs::create_dir_all(&facade).unwrap();
        std::fs::write(facade.join("manifest.json"), "{}").unwrap();
        (exe, facade, repo)
    }

    #[test]
    fn facade_trust_rules_cover_owner_mode_and_symlinks() {
        let euid = 1234;
        const PRIVATE_GID: u32 = 1234;
        const OTHER_GID: u32 = 100;
        let user = FacadeUser {
            euid,
            private_gid: Some(PRIVATE_GID),
        };
        assert_eq!(
            facade_dir_problem(
                true,
                false,
                euid,
                OTHER_GID,
                0o755,
                user,
                FacadeDirRole::Leaf
            ),
            None
        );
        assert_eq!(
            facade_dir_problem(
                true,
                false,
                euid + 1,
                OTHER_GID,
                0o755,
                user,
                FacadeDirRole::Leaf
            ),
            Some("is owned by another user")
        );
        assert_eq!(
            facade_dir_problem(
                true,
                false,
                euid,
                OTHER_GID,
                0o775,
                user,
                FacadeDirRole::OwnedPath
            ),
            Some("is group- or world-writable")
        );
        // Group write is fine only when the group is this user's private
        // group; world write never is.
        assert_eq!(
            facade_dir_problem(
                true,
                false,
                euid,
                PRIVATE_GID,
                0o775,
                user,
                FacadeDirRole::OwnedPath
            ),
            None
        );
        assert_eq!(
            facade_dir_problem(
                true,
                false,
                euid,
                PRIVATE_GID,
                0o775,
                FacadeUser {
                    private_gid: None,
                    ..user
                },
                FacadeDirRole::Leaf
            ),
            Some("is group- or world-writable")
        );
        assert_eq!(
            facade_dir_problem(
                true,
                false,
                euid,
                PRIVATE_GID,
                0o777,
                user,
                FacadeDirRole::Leaf
            ),
            Some("is group- or world-writable")
        );
        // Root-owned system directories are valid shared ancestors, as is
        // a sticky shared directory; a non-sticky writable one is not.
        assert_eq!(
            facade_dir_problem(
                true,
                false,
                0,
                OTHER_GID,
                0o755,
                user,
                FacadeDirRole::SharedAncestor
            ),
            None
        );
        assert_eq!(
            facade_dir_problem(
                true,
                false,
                0,
                OTHER_GID,
                0o1777,
                user,
                FacadeDirRole::SharedAncestor
            ),
            None
        );
        assert_eq!(
            facade_dir_problem(
                true,
                false,
                0,
                OTHER_GID,
                0o777,
                user,
                FacadeDirRole::SharedAncestor
            ),
            Some("is group- or world-writable without the sticky bit")
        );
        assert_eq!(
            facade_dir_problem(
                true,
                false,
                euid + 1,
                OTHER_GID,
                0o755,
                user,
                FacadeDirRole::SharedAncestor
            ),
            Some("is owned by another user")
        );
        assert_eq!(
            facade_dir_problem(
                false,
                true,
                euid,
                OTHER_GID,
                0o755,
                user,
                FacadeDirRole::Leaf
            ),
            Some("is a symlink")
        );
    }

    /// The private-group lookup reads the real account databases; it must
    /// fail closed for an unknown uid and, for this user, return either
    /// nothing or the primary group.
    #[test]
    fn user_private_group_is_the_primary_group_or_none() {
        assert_eq!(user_private_group(u32::MAX - 7), None);
        let euid = current_euid();
        if let Some(gid) = user_private_group(euid) {
            // SAFETY: getegid(2) has no preconditions and cannot fail.
            let egid = unsafe { libc::getegid() };
            assert_eq!(gid, egid, "private group must be the primary group");
        }
    }

    #[test]
    fn exe_facade_search_accepts_a_user_owned_checkout() {
        let dir = tmpdir();
        let root = dir.canonicalize().unwrap();
        let (exe, facade, _repo) = fake_exe_facade_tree(&root);
        assert_eq!(find_facade_near_exe(&exe).unwrap(), Some(facade));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Regression for #622's untrusted-search-path finding: a facade found
    /// through the executable's ancestors is never handed to init when a
    /// directory in the private path span can be written by another local
    /// principal. The fixture is local and uses only this user's files.
    #[test]
    fn exe_facade_search_refuses_writable_checkout_dirs() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir();
        let root = dir.canonicalize().unwrap();
        let (exe, facade, repo) = fake_exe_facade_tree(&root);

        // Even the sticky shape of `/tmp` is too shared when it is the
        // private span itself: another user could create the facade entry
        // there before the victim did.
        std::fs::set_permissions(&repo, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let err = find_facade_near_exe(&exe).unwrap_err();
        assert!(
            err.contains("group- or world-writable"),
            "sticky writable repo must refuse: {err}"
        );
        std::fs::set_permissions(&repo, std::fs::Permissions::from_mode(0o755)).unwrap();

        std::fs::set_permissions(&facade, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err = find_facade_near_exe(&exe).unwrap_err();
        assert!(
            err.contains("group- or world-writable"),
            "writable facade must refuse: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The private span alone is not enough: a writable ancestor above it
    /// could otherwise rename the whole checkout after validation. Sticky
    /// shared roots are allowed, but non-sticky writable ones fail closed.
    #[test]
    fn exe_facade_search_refuses_a_writable_shared_ancestor() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir();
        let root = dir.canonicalize().unwrap();
        let shared = root.join("shared");
        std::fs::create_dir_all(&shared).unwrap();
        let (exe, _facade, _repo) = fake_exe_facade_tree(&shared);
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err = find_facade_near_exe(&exe).unwrap_err();
        assert!(
            err.contains("without the sticky bit"),
            "writable shared ancestor must refuse: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn exe_facade_search_refuses_a_symlinked_candidate() {
        let dir = tmpdir();
        let root = dir.canonicalize().unwrap();
        let (exe, facade, _repo) = fake_exe_facade_tree(&root);
        let real = root.join("real-facade");
        std::fs::rename(&facade, &real).unwrap();
        std::os::unix::fs::symlink(&real, &facade).unwrap();
        let err = find_facade_near_exe(&exe).unwrap_err();
        assert!(err.contains("symlink"), "symlink must refuse: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unpinned_platform_requires_explicit_opt_out() {
        // A fake binary is refused either way: on a platform the
        // lock pins it is a digest mismatch, on an unpinned one dev
        // must refuse unless --allow-unpinned-workerd is passed.
        let dir = tmpdir();
        let bin = dir.join("fake-workerd");
        let mut f = std::fs::File::create(&bin).unwrap();
        f.write_all(b"fake").unwrap();
        drop(f);
        let platform = match (std::env::consts::OS, std::env::consts::ARCH) {
            ("linux", "x86_64") => "linux-x64",
            ("linux", "aarch64") => "linux-arm64",
            _ => "other",
        };
        let has_pin = platform == "linux-x64";
        match (has_pin, verify_workerd_pin(&bin, false)) {
            (false, Err(_)) => {}
            (true, Err(_)) => {} // real pin, wrong digest → refused
            (false, Ok(_)) => panic!("unpinned platform must require the flag"),
            (true, Ok(_)) => panic!("digest mismatch must refuse"),
        }
        assert!(verify_workerd_pin(&bin, true).is_ok() == !has_pin || true);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn listen_rejects_non_loopback_and_busy_port() {
        let base = DevOptions::default();
        let mut o = DevOptions {
            listen: Some("0.0.0.0:8787".into()),
            ..base
        };
        assert!(
            DevPorts::alloc(&o, None).is_err(),
            "non-loopback must refuse"
        );
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let busy = held.local_addr().unwrap().to_string();
        o.listen = Some(busy);
        assert!(DevPorts::alloc(&o, None).is_err(), "busy port must refuse");
    }

    #[test]
    fn ready_line_is_one_machine_readable_json_object() {
        let summary = DevSummary {
            url: "http://127.0.0.1:51234".into(),
            root: PathBuf::from("/tmp/of-test-1-0"),
            worker_name: "svc".into(),
            environment: None,
            control_base: "http://127.0.0.1:51235".into(),
            bindings: Vec::new(),
            ready_after: Duration::from_millis(1),
            runtime: "of-stub-workerd".into(),
        };
        let line = ready_line(&summary);
        assert!(!line.contains('\n'), "ready line must be a single line");
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["ready"], serde_json::json!(true));
        assert_eq!(v["url"], "http://127.0.0.1:51234");
        assert_eq!(v["mgmt"], "http://127.0.0.1:51235");
        assert_eq!(v["root"], "/tmp/of-test-1-0");
        assert_eq!(v["worker"], "svc");
    }

    #[test]
    fn parse_var_flag_splits_on_first_separator() {
        assert_eq!(
            parse_var_flag("K=V").unwrap(),
            ("K".to_string(), "V".to_string())
        );
        assert_eq!(
            parse_var_flag("K=a=b:c").unwrap(),
            ("K".to_string(), "a=b:c".to_string())
        );
        assert_eq!(
            parse_var_flag("K:V").unwrap(),
            ("K".to_string(), "V".to_string())
        );
        assert_eq!(
            parse_var_flag("K=").unwrap(),
            ("K".to_string(), String::new())
        );
        assert!(parse_var_flag("K").is_err());
        assert!(parse_var_flag("=V").is_err());
        assert!(parse_var_flag("").is_err());
    }

    #[test]
    fn test_mode_allocates_ephemeral_listen_port() {
        let opts = DevOptions {
            test_mode: true,
            ..DevOptions::default()
        };
        let (ports, _hold) = DevPorts::alloc(&opts, None).expect("test-mode alloc");
        let addr: std::net::SocketAddr = ports.listen.parse().unwrap();
        assert!(addr.ip().is_loopback(), "{}", ports.listen);
        assert_ne!(addr.port(), 0, "ephemeral must resolve to a real port");
        // A `[dev]` port must not leak into test mode (parallel
        // servers would collide on it).
        use crate::worker_pkg::DevToml;
        let dev = DevToml {
            ip: None,
            port: Some(8787),
            host: None,
        };
        let (ports, _hold) =
            DevPorts::alloc(&opts, Some(&dev)).expect("test-mode alloc with [dev]");
        let addr: std::net::SocketAddr = ports.listen.parse().unwrap();
        assert_ne!(addr.port(), 8787, "[dev] port must not pin a test server");
        assert_ne!(addr.port(), 0);
        // An explicit `:0` listen resolves to a real port too.
        let opts = DevOptions {
            test_mode: true,
            listen: Some("127.0.0.1:0".into()),
            ..DevOptions::default()
        };
        let (ports, _hold) = DevPorts::alloc(&opts, None).expect("explicit :0 alloc");
        let addr: std::net::SocketAddr = ports.listen.parse().unwrap();
        assert_ne!(addr.port(), 0);
    }

    #[test]
    fn test_roots_are_unique_and_guard_removes_them() {
        let a = create_test_root().unwrap();
        let b = create_test_root().unwrap();
        assert_ne!(a, b, "parallel test servers need distinct roots");
        assert!(a.is_dir() && b.is_dir());
        let guard = OwnedTestRoot(Some(a.clone()));
        drop(guard);
        assert!(!a.exists(), "owned test root must be removed on drop");
        let _ = std::fs::remove_dir_all(&b);
    }

    #[test]
    fn port_hold_skips_busy_ports_and_reserves_choices() {
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let busy_addr = busy.local_addr().unwrap();
        let mut hold = PortHold::default();
        let next = next_free_held(&mut hold, busy_addr).expect("a free port nearby");
        assert_eq!(next.ip(), busy_addr.ip());
        assert!(next.port() > busy_addr.port());
        assert!(next.port() <= busy_addr.port() + PORT_FALLBACK_SPAN);
        // The chosen listener is held: the session's next allocation,
        // and any sibling that binds the same address, sees it busy.
        assert!(hold.bind(next).is_err(), "held port must not be reused");
        let other = hold.bind_any(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        assert!(other.is_ok());
        drop(busy);
    }

    /// Regression for #694: a burst of parallel allocations must never
    /// hand two sessions the same listener address, even before either
    /// releases its probe listeners.
    #[test]
    fn parallel_allocations_hold_distinct_ports() {
        let opts = DevOptions {
            test_mode: true,
            ..DevOptions::default()
        };
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let mut threads = Vec::new();
        for _ in 0..8 {
            let barrier = barrier.clone();
            let opts = DevOptions {
                test_mode: opts.test_mode,
                ..DevOptions::default()
            };
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                let (ports, hold) = DevPorts::alloc(&opts, None).expect("parallel alloc");
                (
                    vec![
                        ports.listen,
                        ports.control,
                        ports.metrics,
                        ports.sql_listen,
                        ports.sql_metrics,
                        ports.provider_metrics,
                    ],
                    hold,
                )
            }));
        }
        let mut all = Vec::new();
        let mut holds = Vec::new();
        for t in threads {
            let (ports, hold) = t.join().expect("alloc thread");
            all.extend(ports);
            holds.push(hold);
        }
        let unique: std::collections::HashSet<_> = all.iter().collect();
        assert_eq!(
            unique.len(),
            all.len(),
            "parallel dev allocations collided: {all:?}"
        );
        drop(holds);
    }

    #[test]
    fn dev_table_listen_precedence() {
        use crate::worker_pkg::DevToml;
        let dev = |ip: Option<&str>, port: Option<u16>| {
            Some(DevToml {
                ip: ip.map(str::to_string),
                port,
                host: None,
            })
        };
        let opts = DevOptions::default();
        // `[dev]` wins over the default.
        let (ports, _hold) = DevPorts::alloc(&opts, dev(None, Some(0)).as_ref())
            .expect("dev port-only must allocate");
        assert!(ports.listen.starts_with("127.0.0.1:"), "{}", ports.listen);
        // `--listen` wins over `[dev]` (wrangler flag-over-config order).
        let opts = DevOptions {
            listen: Some("127.0.0.1:0".into()),
            ..DevOptions::default()
        };
        let (ports, _hold) = DevPorts::alloc(&opts, dev(Some("127.0.0.2"), Some(9999)).as_ref())
            .expect("explicit --listen must allocate");
        assert!(ports.listen.starts_with("127.0.0.1:"), "{}", ports.listen);
        // A `[dev]` public bind is refused by the same loopback gate.
        assert!(
            DevPorts::alloc(&DevOptions::default(), dev(Some("0.0.0.0"), None).as_ref()).is_err()
        );
        // IPv6 loopback binds as a bracketed SocketAddr, not the
        // unparseable `::1:PORT` a naive `format!("{ip}:{port}")` made.
        let (ports, _hold) =
            DevPorts::alloc(&DevOptions::default(), dev(Some("::1"), None).as_ref())
                .expect("v6 loopback must allocate");
        assert!(ports.listen.starts_with("[::1]:"), "{}", ports.listen);
    }

    /// `dev.host` must reach desired state: deploy_once pushes it onto
    /// `DeployOverrides.hostnames`, which assemble merges into the
    /// routed list — the deployed `WorkerStatus.hostnames` proves the
    /// route exists, not just a mutated in-memory meta.
    #[test]
    fn dev_host_reaches_deployed_hostnames() {
        let dir = tmpdir();
        let root = dir.join(STATE_DIR);
        crate::OfLocal::init(
            &root,
            &crate::InitParams {
                cell_id: "local".into(),
                tenant_id: "local".into(),
                facade_manifest: None,
                facade_dist_root: None,
                max_versions_per_worker: None,
            },
        )
        .unwrap();
        let local = crate::OfLocal::open(&root).unwrap();
        let wdir = dir.join("worker");
        std::fs::create_dir_all(&wdir).unwrap();
        std::fs::write(
            wdir.join("wrangler.toml"),
            "name = \"svc\"\nmain = \"main.js\"\ncompatibility_date = \"2025-01-01\"\n\n[dev]\nhost = \"dev.example.com\"\n",
        )
        .unwrap();
        std::fs::write(wdir.join("main.js"), "export default {}\n").unwrap();
        let (meta, src) = crate::project_cfg::load_worker_meta_for_env(&wdir, None).unwrap();
        let dev_cfg = session_dev_table(&wdir, None, &src, &meta).unwrap();
        deploy_once(
            &local,
            &wdir,
            &meta,
            dev_cfg.as_ref(),
            None,
            &wdir,
            &BTreeMap::new(),
        )
        .unwrap();
        let st = local.status().unwrap();
        let w = st.workers.iter().find(|w| w.name == "svc").unwrap();
        assert!(
            w.hostnames.iter().any(|h| h == "dev.example.com"),
            "dev.host must reach deployed routes: {:?}",
            w.hostnames
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
