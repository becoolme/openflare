//! `of dev` end-to-end with the stub runtime — real processes:
//!
//!   dev::start → supervise of-host + of-provider + of-sql →
//!   catch-all ingress → stub workerd → file watch → redeploy →
//!   graceful shutdown (no orphan listeners).
//!
//! Requires the workspace binaries under `target/debug/` (of-host
//! built with dev-stub — `cargo test --workspace` provides it).
//! Skips cleanly when binaries or unix-socket bind are unavailable.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Sibling binaries of `target/debug/of` — `None` → skip.
fn bin(name: &str) -> Option<PathBuf> {
    let exe = Path::new(env!("CARGO_BIN_EXE_of"));
    let p = exe.parent()?.join(name);
    p.is_file().then_some(p)
}

fn require_stack() -> Option<(PathBuf, PathBuf, PathBuf, PathBuf)> {
    let host = bin("of-host")?;
    let provider = bin("of-provider")?;
    let sql = bin("of-sql")?;
    let stub = bin("of-stub-workerd")?;
    Some((host, provider, sql, stub))
}

/// Let `of dev` pick the ingress port itself: it holds every probe
/// listener until the child handoff, so parallel sessions cannot draw
/// the same number (issue #694). A port picked here, before `start`,
/// would bypass that reservation.
fn ephemeral_listen() -> String {
    "127.0.0.1:0".to_string()
}

/// Blocking GET with a fixed Host header → (status, body). The error
/// names the failing step and the io error, so a refused or reset
/// connection is diagnosable from the CI log.
fn http_get(addr: &str, host: &str, path: &str) -> Result<(u16, String), String> {
    http_get_with_headers(addr, host, path, &[])
}

/// Blocking GET with additional request headers → (status, body).
fn http_get_with_headers(
    addr: &str,
    host: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
) -> Result<(u16, String), String> {
    let mut s = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("set_read_timeout: {e}"))?;
    let mut req = format!("GET {path} HTTP/1.0\r\nhost: {host}\r\n");
    for (name, value) in extra_headers {
        req.push_str(&format!("{name}: {value}\r\n"));
    }
    req.push_str("connection: close\r\n\r\n");
    s.write_all(req.as_bytes())
        .map_err(|e| format!("write to {addr}: {e}"))?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf)
        .map_err(|e| format!("read from {addr}: {e}"))?;
    let text = String::from_utf8_lossy(&buf).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Ok((status, body.to_string()))
}

fn state_revision(root: &Path) -> u64 {
    let raw = std::fs::read(root.join("state/state.json")).unwrap_or_default();
    serde_json::from_slice::<serde_json::Value>(&raw)
        .ok()
        .and_then(|v| v["revision"].as_u64())
        .unwrap_or(0)
}

/// Poll `root`'s state revision until it moves past `before`, or fail
/// after `timeout`.
async fn wait_revision_past(root: &Path, before: u64, timeout: Duration, what: &str) -> u64 {
    let deadline = Instant::now() + timeout;
    loop {
        let rev = state_revision(root);
        if rev > before {
            return rev;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: revision still {rev} after {timeout:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn worker_fixture(dir: &Path, version: u8) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("of.toml"),
        format!(
            "name = \"dev-worker\"\nmainModule = \"main.js\"\n\
             compatibilityDate = \"2024-09-25\"\n\n[vars]\nMARKER = \"v{version}\"\n"
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("main.js"),
        format!("export default {{ fetch() {{ return new Response('v{version}') }} }}\n"),
    )
    .unwrap();
    std::fs::write(dir.join(".dev.vars"), "DEV_VAR=from-dev-vars\n").unwrap();
}

/// Unix-domain sockets are a hard requirement (mgmt socket + provider
/// listeners); deny → skip like the existing OF_UNIX_TESTS gate.
fn unix_bind_ok(dir: &Path) -> bool {
    let p = dir.join("probe.sock");
    match std::os::unix::net::UnixListener::bind(&p) {
        Ok(_) => {
            let _ = std::fs::remove_file(&p);
            true
        }
        Err(_) => false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dev_start_request_redeploy_cleanup() {
    let Some((host, provider, sql, stub)) = require_stack() else {
        eprintln!("SKIP: workspace binaries not built (cargo test --workspace)");
        return;
    };
    let base = match of_securefs::ShortRoot::new("ofdev") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("SKIP: short root not writable: {e}");
            return;
        }
    };
    if !unix_bind_ok(base.path()) {
        eprintln!("SKIP: unix bind() denied in this sandbox");
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let worker_dir = base.path().join("proj");
    worker_fixture(&worker_dir, 1);

    // resolve_workerd(--stub) checks OF_STUB_WORKERD first — the
    // test binary's exe dir is target/debug/deps, not target/debug.
    std::env::set_var("OF_STUB_WORKERD", &stub);
    let listen = ephemeral_listen();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let session = of_local::dev::start(of_local::dev::DevOptions {
        worker_dir: worker_dir.clone(),
        env_name: None,
        listen: Some(listen.clone()),
        no_watch: false,
        workerd: None,
        stub: true,
        allow_unpinned_workerd: false,
        of_host_bin: Some(host),
        of_provider_bin: Some(provider),
        of_sql_bin: Some(sql),
        facade_dist: Some(repo_facade()),
        stop: Some(stop_rx),
        print_logs: false,
        no_color: true,
        verbose: true,
        test_mode: false,
        state_root: None,
        vars: Default::default(),
    })
    .await
    .unwrap_or_else(|e| {
        let _ = stop_tx.send(true);
        panic!("dev start failed: {e}");
    });
    // env override for stub resolution
    assert!(session.summary.url.starts_with("http://127.0.0.1:"));
    assert_eq!(session.summary.worker_name, "dev-worker");
    assert!(session
        .summary
        .bindings
        .iter()
        .any(|l| l.contains("MARKER")));
    assert_eq!(session.summary.runtime, "of-stub-workerd");

    // Catch-all: the explicit loopback allow-list routes to the worker;
    // arbitrary Hosts and cross-site browser requests fail closed.
    let addr = session
        .summary
        .url
        .trim_start_matches("http://")
        .to_string();
    let (st, body) = http_get(&addr, "localhost", "/").expect("ingress request");
    assert_eq!(st, 200, "catch-all request must route: {body}");
    assert!(body.contains("stub ok"), "stub runtime serving: {body}");
    let (st, body) = http_get(&addr, "anything.example.com", "/").expect("ingress request");
    assert_eq!(st, 404, "arbitrary host must not route: {body}");
    assert!(
        body.contains("unknown_host"),
        "arbitrary host failure: {body}"
    );
    let (st, body) =
        http_get_with_headers(&addr, "localhost", "/", &[("sec-fetch-site", "cross-site")])
            .expect("ingress request");
    assert_eq!(
        st, 403,
        "cross-site browser request must be refused: {body}"
    );
    assert!(
        body.contains("dev_browser_forbidden"),
        "cross-site failure: {body}"
    );

    // .dev.vars merged into vars.json (var ref + value materialized).
    let vars: serde_json::Value = serde_json::from_slice(
        &std::fs::read(base.path().join("proj/.of/vars/vars.json")).unwrap(),
    )
    .unwrap();
    assert!(
        vars["local"]
            .as_object()
            .unwrap()
            .iter()
            .any(|(k, v)| k.ends_with(":DEV_VAR") && *v == "from-dev-vars"),
        ".dev.vars must land in vars.json: {vars}"
    );

    // File change → watch → redeploy → revision bump.
    // `start` snapshots the watch baseline before it returns, so an
    // edit made right now is a change the watcher must act on.
    let rev_before = state_revision(&base.path().join("proj/.of"));
    worker_fixture(&worker_dir, 2);
    wait_revision_past(
        &base.path().join("proj/.of"),
        rev_before,
        Duration::from_secs(60),
        "watch redeploy never fired",
    )
    .await;

    // Graceful shutdown: session ends, all listeners close.
    session.shutdown();
    let res = tokio::time::timeout(Duration::from_secs(30), session.wait())
        .await
        .expect("session wait timed out");
    assert!(res.is_ok(), "clean stop: {res:?}");
    assert!(
        TcpStream::connect(&addr).is_err(),
        "ingress must be closed after shutdown"
    );
    assert!(
        TcpStream::connect(session_control_addr(&base.path().join("proj/.of")).as_str()).is_err(),
        "control listener must be closed after shutdown"
    );
}

/// Parse controlListen out of the generated dev host config.
fn session_control_addr(root: &Path) -> String {
    let text = std::fs::read_to_string(root.join("config/of-host.toml")).unwrap();
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("controlListen") {
            return rest
                .trim_start_matches([' ', '='])
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .to_string();
        }
    }
    panic!("no controlListen in dev config")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dev_no_watch_never_redeploys() {
    let Some((host, provider, sql, _stub)) = require_stack() else {
        eprintln!("SKIP: workspace binaries not built");
        return;
    };
    let base = match of_securefs::ShortRoot::new("ofdevnw") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("SKIP: short root not writable: {e}");
            return;
        }
    };
    if !unix_bind_ok(base.path()) {
        eprintln!("SKIP: unix bind() denied in this sandbox");
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let worker_dir = base.path().join("proj");
    worker_fixture(&worker_dir, 1);

    std::env::set_var("OF_STUB_WORKERD", &_stub);
    let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let session = of_local::dev::start(of_local::dev::DevOptions {
        worker_dir: worker_dir.clone(),
        env_name: None,
        listen: Some(ephemeral_listen()),
        no_watch: true,
        workerd: None,
        stub: true,
        allow_unpinned_workerd: false,
        of_host_bin: Some(host),
        of_provider_bin: Some(provider),
        of_sql_bin: Some(sql),
        facade_dist: Some(repo_facade()),
        stop: Some(stop_rx),
        print_logs: false,
        no_color: true,
        verbose: true,
        test_mode: false,
        state_root: None,
        vars: Default::default(),
    })
    .await
    .expect("dev start");
    // `start` returns only after the first deploy has written its
    // revision, so this baseline cannot move on its own.
    let state = base.path().join("proj/.of");
    let rev_before = state_revision(&state);
    assert!(
        rev_before > 0,
        "first deploy must have landed before start returns"
    );
    worker_fixture(&worker_dir, 9);
    // A negative check needs an observation window: about three watcher
    // cycles (250ms poll + 300ms debounce). Polling fails as soon as a
    // broken watcher redeploys. Nothing else bumps the revision, so a
    // slow runner can only make this pass vacuously, never fail it.
    let quiet_until = Instant::now() + Duration::from_millis(1600);
    while Instant::now() < quiet_until {
        assert_eq!(
            state_revision(&state),
            rev_before,
            "--no-watch must not redeploy"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    session.shutdown();
    let res = tokio::time::timeout(Duration::from_secs(30), session.wait())
        .await
        .expect("session wait timed out");
    assert!(res.is_ok());
}

/// The repo's facade dir (`manifest.json` + `dist/`). The auto-discovery
/// walks up from the test exe, which breaks when `CARGO_TARGET_DIR`
/// points outside the repo, so tests pass it explicitly.
fn repo_facade() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../facade")
}

/// Real-workerd counterpart of the smoke above: the uploaded worker code is
/// actually executed, and a file update is picked up by the watcher and the
/// NEW response is served. Gated on `OF_WORKERD_BIN` (the real-workerd CI
/// job); ignored in the regular suite.
#[ignore = "requires OF_WORKERD_BIN and workspace binaries"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dev_real_workerd_runs_new_code_after_redeploy() {
    let workerd = match std::env::var("OF_WORKERD_BIN") {
        Ok(p) if !p.is_empty() => PathBuf::from(p),
        _ => {
            eprintln!("SKIP: OF_WORKERD_BIN unset");
            return;
        }
    };
    if !workerd.is_file() {
        eprintln!("SKIP: OF_WORKERD_BIN not a file: {}", workerd.display());
        return;
    }
    let Some((host, provider, sql, _stub)) = require_stack() else {
        eprintln!("SKIP: workspace binaries not built");
        return;
    };
    let base = match of_securefs::ShortRoot::new("ofdevwk") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("SKIP: short root not writable: {e}");
            return;
        }
    };
    if !unix_bind_ok(base.path()) {
        eprintln!("SKIP: unix bind() denied in this sandbox");
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let worker_dir = base.path().join("proj");
    worker_fixture(&worker_dir, 1);

    let listen = ephemeral_listen();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let session = of_local::dev::start(of_local::dev::DevOptions {
        worker_dir: worker_dir.clone(),
        env_name: None,
        listen: Some(listen.clone()),
        no_watch: false,
        workerd: Some(workerd),
        stub: false,
        allow_unpinned_workerd: true,
        of_host_bin: Some(host),
        of_provider_bin: Some(provider),
        of_sql_bin: Some(sql),
        facade_dist: Some(repo_facade()),
        stop: Some(stop_rx),
        print_logs: false,
        no_color: true,
        verbose: true,
        test_mode: false,
        state_root: None,
        vars: Default::default(),
    })
    .await
    .unwrap_or_else(|e| {
        let _ = stop_tx.send(true);
        panic!("dev start failed: {e}");
    });
    let addr = session
        .summary
        .url
        .trim_start_matches("http://")
        .to_string();

    async fn wait_body(addr: &str, expected: &str) -> bool {
        for _ in 0..400 {
            if let Ok((200, body)) = http_get(addr, "localhost", "/") {
                if body.contains(expected) {
                    return true;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }

    assert!(
        wait_body(&addr, "v1").await,
        "uploaded v1 code must actually run on real workerd"
    );
    worker_fixture(&worker_dir, 2);
    assert!(
        wait_body(&addr, "v2").await,
        "after update the NEW code must be served"
    );

    session.shutdown();
    let res = tokio::time::timeout(Duration::from_secs(30), session.wait())
        .await
        .expect("session wait timed out");
    assert!(res.is_ok(), "clean stop: {res:?}");
}

/// Test mode (`of dev --test`): fresh temp root per server, ephemeral
/// port, and shutdown removes the owned root. Two live servers must
/// not collide on port or root.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dev_test_mode_temp_roots_parallel_and_cleanup() {
    let Some((host, provider, sql, stub)) = require_stack() else {
        eprintln!("SKIP: workspace binaries not built (cargo test --workspace)");
        return;
    };
    let base = match of_securefs::ShortRoot::new("ofdevtm") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("SKIP: short root not writable: {e}");
            return;
        }
    };
    if !unix_bind_ok(base.path()) {
        eprintln!("SKIP: unix bind() denied in this sandbox");
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let worker_dir = base.path().join("proj");
    worker_fixture(&worker_dir, 1);
    std::env::set_var("OF_STUB_WORKERD", &stub);

    let start_test_session = |host: PathBuf, provider: PathBuf, sql: PathBuf| {
        let worker_dir = worker_dir.clone();
        let facade = repo_facade();
        async move {
            of_local::dev::start(of_local::dev::DevOptions {
                worker_dir,
                env_name: None,
                listen: None,
                no_watch: false,
                workerd: None,
                stub: true,
                allow_unpinned_workerd: false,
                of_host_bin: Some(host),
                of_provider_bin: Some(provider),
                of_sql_bin: Some(sql),
                facade_dist: Some(facade),
                stop: None,
                print_logs: false,
                no_color: true,
                verbose: false,
                test_mode: true,
                state_root: None,
                vars: Default::default(),
            })
            .await
        }
    };

    // Both sessions start concurrently: the port allocator must hand
    // out disjoint listener addresses even when the two boots overlap.
    let (first, second) = tokio::join!(
        start_test_session(host.clone(), provider.clone(), sql.clone()),
        start_test_session(host, provider, sql)
    );
    let first = first.expect("first test-mode session");
    let second = second.expect("second test-mode session");
    let first_root = first.summary.root.clone();
    let first_url = first.summary.url.clone();
    assert!(
        !first_root.starts_with(base.path().join("proj")),
        "test-mode root must be a fresh temp dir, not <worker>/.of: {first_root:?}"
    );
    assert!(first_root.is_dir(), "temp root created: {first_root:?}");
    let first_addr = first_url.trim_start_matches("http://").to_string();
    let port: u16 = first_addr
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .expect("ephemeral port in url");
    assert_ne!(port, 0, "test-mode url must name a real port");

    let (st, body) = http_get(&first_addr, "localhost", "/").expect("first ingress request");
    assert_eq!(st, 200, "test-mode session must serve: {body}");

    // The two sessions must not share the ingress or the host control
    // listener (the #694 collision showed up on control).
    assert_ne!(second.summary.url, first_url);
    assert_ne!(second.summary.control_base, first.summary.control_base);
    assert_ne!(second.summary.root, first_root);

    // `start` returning means serving, for the second session too.
    // Check it before touching the first, so a bad second boot is not
    // misreported as damage from the first session's shutdown.
    let second_addr = second.summary.url.trim_start_matches("http://").to_string();
    let (st, body) = http_get(&second_addr, "localhost", "/").expect("second ingress request");
    assert_eq!(st, 200, "second test-mode session must serve: {body}");

    // Shutting the first down removes only its root.
    first.shutdown();
    let res = tokio::time::timeout(Duration::from_secs(30), first.wait())
        .await
        .expect("first session wait timed out");
    assert!(res.is_ok(), "clean stop: {res:?}");
    assert!(!first_root.exists(), "owned temp root must be removed");
    assert!(
        TcpStream::connect(&first_addr).is_err(),
        "first ingress must be closed after shutdown"
    );
    let (st, _) = http_get(&second_addr, "localhost", "/").expect("second still serving");
    assert_eq!(st, 200, "second server unaffected by first shutdown");

    let second_root = second.summary.root.clone();
    second.shutdown();
    let res = tokio::time::timeout(Duration::from_secs(30), second.wait())
        .await
        .expect("second session wait timed out");
    assert!(res.is_ok());
    assert!(!second_root.exists(), "second temp root must be removed");
}

/// A broken project in test mode fails `start` immediately — the JS
/// `listen()` rejection path — instead of hanging until a timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dev_test_mode_bad_config_fails_fast() {
    let Some((host, provider, sql, stub)) = require_stack() else {
        eprintln!("SKIP: workspace binaries not built");
        return;
    };
    let base = match of_securefs::ShortRoot::new("ofdevtmf") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("SKIP: short root not writable: {e}");
            return;
        }
    };
    let worker_dir = base.path().join("empty");
    std::fs::create_dir_all(&worker_dir).unwrap();
    std::env::set_var("OF_STUB_WORKERD", &stub);
    let started = tokio::time::timeout(
        Duration::from_secs(30),
        of_local::dev::start(of_local::dev::DevOptions {
            worker_dir: worker_dir.clone(),
            env_name: None,
            listen: None,
            no_watch: false,
            workerd: None,
            stub: true,
            allow_unpinned_workerd: false,
            of_host_bin: Some(host),
            of_provider_bin: Some(provider),
            of_sql_bin: Some(sql),
            facade_dist: Some(repo_facade()),
            stop: None,
            print_logs: false,
            no_color: true,
            verbose: false,
            test_mode: true,
            state_root: None,
            vars: Default::default(),
        }),
    )
    .await
    .expect("bad config must fail fast, not hang");
    let err = match started {
        Ok(session) => {
            session.shutdown();
            let _ = session.wait().await;
            panic!("no worker config must be an error");
        }
        Err(e) => e,
    };
    assert!(
        format!("{err}").contains("config") || format!("{err}").contains("worker"),
        "error should name the config problem: {err}"
    );
}

/// The CLI contract the JS package drives: `of dev --test` prints one
/// ready JSON line on stdout, serves the worker, applies `--var`,
/// and exits cleanly on SIGTERM (the signal `close()` sends). An
/// explicit `--root` is caller-owned and survives the shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dev_test_cli_ready_line_fetch_sigterm() {
    let Some((host, provider, sql, stub)) = require_stack() else {
        eprintln!("SKIP: workspace binaries not built (cargo test --workspace)");
        return;
    };
    let base = match of_securefs::ShortRoot::new("ofdevcli") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("SKIP: short root not writable: {e}");
            return;
        }
    };
    if !unix_bind_ok(base.path()) {
        eprintln!("SKIP: unix bind() denied in this sandbox");
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let worker_dir = base.path().join("proj");
    worker_fixture(&worker_dir, 1);
    let state_root = base.path().join("state");

    let of_bin = env!("CARGO_BIN_EXE_of");
    let mut child = std::process::Command::new(of_bin)
        .arg("dev")
        .arg("--test")
        .arg("--stub")
        .arg("--root")
        .arg(&state_root)
        .arg("--var")
        .arg("CLI_MARKER=from-cli")
        .arg("--facade-dist")
        .arg(repo_facade())
        .arg("--of-host-bin")
        .arg(&host)
        .arg("--of-provider-bin")
        .arg(&provider)
        .arg("--of-sql-bin")
        .arg(&sql)
        .arg(&worker_dir)
        .env("OF_STUB_WORKERD", &stub)
        .env("OF_NO_UPDATE_CHECK", "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn of dev --test");

    // Forward stdout lines over a channel so the test can wait for
    // the ready line with a deadline instead of blocking forever.
    let mut stdout = child.stdout.take().expect("piped stdout");
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        use std::io::BufRead;
        let reader = std::io::BufReader::new(&mut stdout);
        for line in reader.lines() {
            match line {
                Ok(l) => {
                    if tx.send(l).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    // Drain stderr line by line into a shared buffer, so a failure
    // while the child is still alive can show what it printed so far.
    let stderr_pipe = child.stderr.take().expect("piped stderr");
    let stderr_buf = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    {
        let buf = stderr_buf.clone();
        std::thread::spawn(move || {
            use std::io::BufRead;
            for line in std::io::BufReader::new(stderr_pipe).lines() {
                let Ok(line) = line else { break };
                let mut b = buf.lock().unwrap_or_else(|e| e.into_inner());
                b.push_str(&line);
                b.push('\n');
            }
        });
    }
    let stderr_text =
        |buf: &std::sync::Mutex<String>| buf.lock().unwrap_or_else(|e| e.into_inner()).clone();

    // Wait for the ready line, the child's exit, or the deadline. The
    // child bounds its own boot (launch gate and `/readyz` timeouts)
    // and exits with an error when one expires, so the deadline here is
    // only a backstop for a hung child and sits above those bounds.
    let ready_timeout = Duration::from_secs(300);
    let deadline = Instant::now() + ready_timeout;
    let mut ready: Option<serde_json::Value> = None;
    while ready.is_none() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let _ = child.kill();
            panic!(
                "no ready line within {ready_timeout:?}; stderr: {}",
                stderr_text(&stderr_buf)
            );
        }
        match rx.recv_timeout(remaining.min(Duration::from_secs(2))) {
            Ok(line) => {
                // Non-ready stdout lines before the ready line are
                // tolerated (early JSON log records); the JS client
                // uses the same rule.
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) {
                    if v["ready"] == serde_json::json!(true) {
                        ready = Some(v);
                    }
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if let Some(status) = child.try_wait().expect("try_wait") {
                    panic!(
                        "of dev --test exited {status} before ready; stderr: {}",
                        stderr_text(&stderr_buf)
                    );
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                // stdout closed without a ready line: the child is
                // exiting. Report its status rather than timing out.
                let _ = child.kill();
                let status = child.wait().expect("wait");
                panic!(
                    "of dev --test closed stdout before ready (exit {status}); stderr: {}",
                    stderr_text(&stderr_buf)
                );
            }
        }
    }
    let ready = ready.expect("ready line");
    let url = ready["url"].as_str().expect("ready url").to_string();
    let addr = url.trim_start_matches("http://").to_string();
    assert!(
        ready["mgmt"]
            .as_str()
            .is_some_and(|m| m.starts_with("http://127.0.0.1:")),
        "ready mgmt: {ready}"
    );
    assert_eq!(
        ready["root"].as_str(),
        Some(state_root.display().to_string()).as_deref(),
        "ready root echoes the explicit --root"
    );
    let (st, body) = http_get(&addr, "localhost", "/").expect("ingress request");
    assert_eq!(st, 200, "CLI test-mode server must serve: {body}");

    // `--var` reached the deployed vars.
    let vars: serde_json::Value =
        serde_json::from_slice(&std::fs::read(state_root.join("vars/vars.json")).unwrap()).unwrap();
    assert!(
        vars["local"]
            .as_object()
            .unwrap()
            .iter()
            .any(|(k, v)| k.ends_with(":CLI_MARKER") && *v == "from-cli"),
        "--var must land in vars.json: {vars}"
    );

    // SIGTERM (what the JS close() sends first) stops the stack.
    // SAFETY: child.id() is a live pid this test just spawned.
    let rc = unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    assert_eq!(rc, 0, "SIGTERM to child");
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(s) = child.try_wait().expect("try_wait") {
            break s;
        }
        assert!(
            Instant::now() < deadline,
            "of dev --test must exit within 30s of SIGTERM; stderr: {}",
            stderr_text(&stderr_buf)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(status.success(), "clean exit after SIGTERM: {status}");
    assert!(
        TcpStream::connect(&addr).is_err(),
        "ingress must be closed after SIGTERM"
    );
    assert!(
        state_root.exists(),
        "an explicit --root is caller-owned and must survive shutdown"
    );
}

/// wrangler `connect` on real workerd: `of dev` binds the declared port on
/// loopback and hands each connection to the Worker's `connect` handler,
/// half-close included. Gated like the redeploy test above.
#[ignore = "requires OF_WORKERD_BIN and workspace binaries"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dev_real_workerd_serves_wrangler_connect() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let workerd = match std::env::var("OF_WORKERD_BIN") {
        Ok(p) if !p.is_empty() && std::path::Path::new(&p).is_file() => PathBuf::from(p),
        _ => return eprintln!("SKIP: OF_WORKERD_BIN unset"),
    };
    let Some((host, provider, sql, _stub)) = require_stack() else {
        return eprintln!("SKIP: workspace binaries not built");
    };
    let base = of_securefs::ShortRoot::new("ofdevtc").unwrap();
    if !unix_bind_ok(base.path()) {
        return eprintln!("SKIP: unix bind() denied in this sandbox");
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let dir = base.path().join("proj");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("wrangler.toml"),
        format!(
            "name = \"tcp-worker\"\nmain = \"main.js\"\ncompatibility_date = \"2025-01-01\"\nno_bundle = true\n\n\
             [[connect]]\nprotocol = \"tcp\"\nport = {port}\n"
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("main.js"),
        "export default {\n  fetch() { return new Response('ok') },\n  \
         async connect(socket) {\n    const text = await new Response(socket.readable).text();\n    \
         const w = socket.writable.getWriter();\n    \
         await w.write(new TextEncoder().encode('echo:' + text));\n    await w.close();\n  },\n};\n",
    )
    .unwrap();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let session = of_local::dev::start(of_local::dev::DevOptions {
        worker_dir: dir,
        env_name: None,
        listen: Some(ephemeral_listen()),
        no_watch: true,
        workerd: Some(workerd),
        stub: false,
        allow_unpinned_workerd: true,
        of_host_bin: Some(host),
        of_provider_bin: Some(provider),
        of_sql_bin: Some(sql),
        facade_dist: Some(repo_facade()),
        stop: Some(stop_rx),
        print_logs: false,
        no_color: true,
        verbose: true,
        test_mode: false,
        state_root: None,
        vars: Default::default(),
    })
    .await
    .unwrap_or_else(|e| {
        let _ = stop_tx.send(true);
        panic!("dev start failed: {e}");
    });
    let mut got = String::new();
    for _ in 0..200 {
        got.clear();
        if let Ok(mut c) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            let _ = c.write_all(b"ping").await;
            let _ = c.shutdown().await;
            let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_string(&mut got)).await;
            if got == "echo:ping" {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(got, "echo:ping", "connect handler must see EOF and reply");
    session.shutdown();
    let res = tokio::time::timeout(Duration::from_secs(30), session.wait()).await;
    assert!(matches!(res, Ok(Ok(_))), "clean stop: {res:?}");
}
