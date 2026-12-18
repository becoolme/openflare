use super::*;
use std::path::PathBuf;

mod write_executable {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../test-support/write_executable.rs"
    ));
}
use write_executable::write_executable_script;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "of-check-test-{}-{}-{}",
        tag,
        std::process::id(),
        std::sync::atomic::AtomicU64::new(0).fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

const SAMPLE: &str = "const config :Workerd.Config = (\n  services = [\n    ( name = \"w1\", worker = (\n        durableObjectStorage = (localDisk = \"ds\"),\n    ) ),\n    ( name = \"ds\", disk = (path = \"/live/do-store/w_abc\", writable = true) ),\n    ( name = \"ds2\", disk = (path = \"/live/do-store/w_def\", writable = true) ),\n    ( name = \"bb\", external = (http = ()) ),\n  ],\n  sockets = [\n    ( name = \"http\", address = \"unix:sock/w1.sock\", http = (), service = \"w1\" ),\n  ],\n);\n";

#[test]
fn isolated_variant_scrubs_disks_and_sockets() {
    let dir = tmpdir("iso");
    let scratch = dir.join("scratch");
    let out = isolated_variant(SAMPLE, &scratch).unwrap();
    assert!(
        !out.contains("/live/do-store"),
        "live disk path must not survive: {out}"
    );
    assert!(!out.contains("unix:sock"), "live socket must go: {out}");
    assert!(out.contains("127.0.0.1:0"));
    assert!(out.contains("disk-0") && out.contains("disk-1"), "{out}");
    assert!(scratch.join("disk-0").is_dir() && scratch.join("disk-1").is_dir());
    // localDisk still names the disk SERVICE — unchanged.
    assert!(out.contains("localDisk = \"ds\""));
}

#[test]
fn isolated_variant_keeps_unix_binding_values_unchanged() {
    let dir = tmpdir("iso-bindings");
    let scratch = dir.join("scratch");
    let text = SAMPLE.replace(
        "        durableObjectStorage = (localDisk = \"ds\"),\n",
        concat!(
            "        durableObjectStorage = (localDisk = \"ds\"),\n",
            "        bindings = [\n",
            "          (name = \"SOCKET\", text = \"unix:/x\"),\n",
            "          (name = \"CONFIG\", json = \"unix:/x\"),\n",
            "          (name = \"JSON_STRING\", json = \"\\\"unix:/x\\\"\"),\n",
            "          (name = \"LOOKALIKE\", text = \"address = \\\"unix:/x\\\" socketPath = \\\"unix:/y\\\"\"),\n",
            "        ],\n",
        ),
    );
    let out = isolated_variant(&text, &scratch).unwrap();
    assert!(
        out.contains("(name = \"SOCKET\", text = \"unix:/x\")"),
        "{out}"
    );
    assert!(
        out.contains("(name = \"CONFIG\", json = \"unix:/x\")"),
        "{out}"
    );
    assert!(
        out.contains("(name = \"JSON_STRING\", json = \"\\\"unix:/x\\\"\")"),
        "{out}"
    );
    assert!(
        out.contains(
            "(name = \"LOOKALIKE\", text = \"address = \\\"unix:/x\\\" socketPath = \\\"unix:/y\\\"\")"
        ),
        "{out}"
    );
    assert!(!out.contains("unix:sock"), "{out}");
}

#[test]
fn isolated_variant_rejects_residual_socket_address() {
    let dir = tmpdir("iso-addr");
    let scratch = dir.join("scratch");
    // Unterminated sockets block (format drift): the rewriter leaves
    // the address untouched, so the residual guard must reject it.
    let text = concat!(
        "const config :Workerd.Config = (\n",
        "  services = [\n",
        "    ( name = \"w1\", worker = () ),\n",
        "  ],\n",
        "  sockets = [\n",
        "    ( name = \"http\", address = \"unix:sock/w1.sock\", http = (), service = \"w1\" ),\n",
    );
    let err = isolated_variant(text, &scratch).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("unrewritten unix socket"), "{err}");
}

#[test]
fn isolated_variant_rejects_residual_socket_path() {
    let dir = tmpdir("iso-sockpath");
    let scratch = dir.join("scratch");
    let text = concat!(
        "const config :Workerd.Config = (\n",
        "  services = [\n",
        "    ( name = \"wc\", worker = ( containerEngine = (localDocker = (socketPath = \"unix:/data/container-agent/sockets/local.sock\")) ) ),\n",
        "  ],\n",
        "  sockets = [\n",
        "  ],\n",
        ");\n",
    );
    let err = isolated_variant(text, &scratch).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("unrewritten unix socket"), "{err}");
}

#[test]
fn isolated_variant_scrubs_container_engine_endpoint() {
    let dir = tmpdir("iso-container");
    let scratch = dir.join("scratch");
    let text = SAMPLE.replace(
        "    ( name = \"bb\", external = (http = ()) ),\n",
        "    ( name = \"bb\", external = (http = ()) ),\n    ( name = \"wc\", worker = ( containerEngine = (localDocker = (socketPath = \"unix:/data/container-agent/sockets/local.sock\", containerEgressInterceptorImage = \"example/proxy@sha256:abc\", sessionId = \"of-local\")) ) ),\n",
    );
    let out = isolated_variant(&text, &scratch).unwrap();
    assert!(!out.contains("/data/container-agent"), "{out}");
    assert!(
        out.contains("socketPath = \"docker-addr\", containerEgressInterceptorImage"),
        "{out}"
    );
    assert!(!out.contains("docker-addr\"\""), "{out}");
}

const PREWARM_SAMPLE: &str = "const config :Workerd.Config = (\n  services = [\n    ( name = \"w1\", worker = (\n        durableObjectStorage = (localDisk = \"ds\"),\n    ) ),\n    ( name = \"ds\", disk = (path = \"/live/do-store/w_abc\", writable = true) ),\n  ],\n  sockets = [\n    ( name = \"sock-w1\", address = \"unix:gen9/sock/w1.sock\", http = (), service = \"w1\" ),\n    ( name = \"of-waituntil\", address = \"unix:gen9/sock/of-waituntil.sock\", http = (), service = \"of-wu-probe\" ),\n    ( name = \"of-switch\", address = \"unix:gen9/sock/of-sw.sock\", http = (), service = \"of-wu-probe\" ),\n  ],\n);\n";

#[test]
fn prewarm_variant_repoints_disks_strips_marker_keeps_sockets() {
    let dir = tmpdir("pre");
    let scratch = dir.join("scratch");
    let (out, marker) = prewarm_variant(PREWARM_SAMPLE, &scratch).unwrap();
    assert!(marker, "marker socket must be found and stripped");
    // Real socket surface is preserved — only the marker went.
    assert!(out.contains("unix:gen9/sock/w1.sock"), "{out}");
    assert!(out.contains("of-waituntil"), "{out}");
    assert!(!out.contains("of-switch"), "marker must be gone: {out}");
    // Disks moved to scratch; live path is nowhere.
    assert!(!out.contains("/live/do-store"), "{out}");
    assert!(out.contains("disk-0"), "{out}");
    assert!(scratch.join("disk-0").is_dir());
    // localDisk service NAME unchanged — the worker's binding is intact.
    assert!(out.contains("localDisk = \"ds\""));
}

#[test]
fn prewarm_variant_reports_missing_marker_for_fallback() {
    // A pre-MIG-13 render has no marker socket — the bool tells
    // the supervisor to use the classic serialized launch.
    let dir = tmpdir("pre-nm");
    let scratch = dir.join("scratch");
    let no_marker = PREWARM_SAMPLE.replace(
        "    ( name = \"of-switch\", address = \"unix:gen9/sock/of-sw.sock\", http = (), service = \"of-wu-probe\" ),\n",
        "",
    );
    let (out, marker) = prewarm_variant(&no_marker, &scratch).unwrap();
    assert!(!marker);
    assert!(!out.contains("/live/do-store"), "{out}");
}

#[test]
fn prewarm_variant_without_disks_still_strips_marker() {
    // The twin must also be correct with zero disk services
    // (e.g. a worker whose namespace rides another's storage).
    let dir = tmpdir("pre-nodisk");
    let scratch = dir.join("scratch");
    let no_disk = PREWARM_SAMPLE.replace(
        "    ( name = \"ds\", disk = (path = \"/live/do-store/w_abc\", writable = true) ),\n",
        "",
    );
    let (out, marker) = prewarm_variant(&no_disk, &scratch).unwrap();
    assert!(marker);
    assert!(!out.contains("of-switch"), "{out}");
    assert!(out.contains("unix:gen9/sock/w1.sock"), "{out}");
}

/// MIG-13-r5: the pre-clear path list comes from the `sockets`
/// block ONLY — same emit confinement the marker strip relies
/// on.
#[test]
fn unix_socket_bind_paths_reads_sockets_block_only() {
    let paths = unix_socket_bind_paths(PREWARM_SAMPLE);
    assert_eq!(
        paths,
        vec![
            PathBuf::from("gen9/sock/w1.sock"),
            PathBuf::from("gen9/sock/of-waituntil.sock"),
            PathBuf::from("gen9/sock/of-sw.sock"),
        ],
        "{paths:?}"
    );
}

/// `unix:` outside the sockets block (a disk path, a service
/// address, prose) must never be collected — the pre-clear
/// unlinks only what the execve'd image will re-bind.
#[test]
fn unix_socket_bind_paths_ignores_non_socket_unix_literals() {
    let text = concat!(
        "const config :Workerd.Config = (\n",
        "  services = [\n",
        "    ( name = \"x\", disk = (path = \"unix:/planted.sock\") ),\n",
        "  ],\n",
        "  sockets = [\n",
        "    ( name = \"w0\", address = \"unix:/g/sock/w0.sock\", http = (), service = \"w0\" ),\n",
        "  ],\n",
        ");\n",
        "unix:/prose.sock should not parse\n",
    );
    assert_eq!(
        unix_socket_bind_paths(text),
        vec![PathBuf::from("/g/sock/w0.sock")]
    );
}

/// No sockets block → empty (never an error — the caller's
/// containment check does the failing).
#[test]
fn unix_socket_bind_paths_empty_without_block() {
    assert!(unix_socket_bind_paths("(services = [])").is_empty());
}

fn fake_workerd(dir: &Path, script: &str, code: i32) -> PathBuf {
    let bin = dir.join("workerd");
    write_executable_script(&bin, &format!("#!/bin/sh\n{script}\nexit {code}\n"), 0o755);
    bin
}

fn cfg(dir: &Path) -> PathBuf {
    let c = dir.join("config.capnp");
    std::fs::write(&c, b"(services = [])").unwrap();
    c
}

#[test]
fn verdict_uses_full_stderr_not_tail() {
    // Real error FIRST, then enough sentinel spam to push it past
    // the 4 KiB detail tail — a tail-based verdict would pass.
    let dir = tmpdir("tail");
    let bin = fake_workerd(
        &dir,
        "echo 'service w: Uncaught Error: No such module \"x\".' >&2\ni=0; while [ $i -lt 400 ]; do echo 'Tests failed!' >&2; i=$((i+1)); done\necho 'No tests found!' >&2",
        1,
    );
    // The verdict must reject even though the last 4 KiB (what
    // the returned detail shows) is sentinel-only.
    let err = check_workerd_loads(&bin, &cfg(&dir), &[], &[], &[])
        .expect_err("error hidden past the tail must still reject");
    assert!(err.contains("Tests failed!"), "{err}");
}

#[test]
fn detail_leads_with_first_non_benign_line() {
    // MIG-1: real load error BEFORE the sentinel tail — the detail
    // must contain it, not just the tail's sentinels.
    let dir = tmpdir("head");
    let bin = fake_workerd(
        &dir,
        "echo 'config error: service w1: missing compatibility flag' >&2\necho 'Tests failed!' >&2\necho 'No tests found!' >&2",
        1,
    );
    let err = check_workerd_loads(&bin, &cfg(&dir), &[], &[], &[])
        .expect_err("non-benign output must reject");
    assert!(
        err.starts_with("config error: service w1"),
        "first non-benign line must lead the detail: {err}"
    );
    assert!(err.contains("No tests found!"), "{err}");
}

#[test]
fn oversized_stderr_rejects() {
    let dir = tmpdir("big");
    let bin = fake_workerd(
        &dir,
        "head -c 300000 /dev/zero | tr '\\0' 'y' >&2\necho 'No tests found!' >&2",
        1,
    );
    let err = check_workerd_loads(&bin, &cfg(&dir), &[], &[], &[])
        .expect_err("over-cap stderr cannot be classified");
    assert!(err.contains("cap"), "{err}");
}

#[test]
fn sentinels_with_wrong_exit_code_reject() {
    // Only exit 1 is the documented "no tests" path — a crash
    // code plus forged sentinels must not pass.
    let dir = tmpdir("code");
    let bin = fake_workerd(
        &dir,
        "echo 'No tests found!' >&2\necho 'Tests failed!' >&2",
        3,
    );
    check_workerd_loads(&bin, &cfg(&dir), &[], &[], &[])
        .expect_err("exit 3 + sentinels must reject");
}

#[test]
fn short_needles_are_redacted() {
    let dir = tmpdir("short");
    let bin = fake_workerd(&dir, "echo 'service w: bad value s3cr3t leaked' >&2", 1);
    let err = check_workerd_loads(&bin, &cfg(&dir), &[], &[], &["s3cr3t".to_string()])
        .expect_err("must reject");
    assert!(!err.contains("s3cr3t"), "short needle leaked: {err}");
}

#[test]
fn json_mode_sentinel_on_stdout_passes() {
    // structuredLogging = true (every OF render): `No tests
    // found!` lands on stdout, `Tests failed!` on stderr.
    let dir = tmpdir("json");
    let bin = fake_workerd(
        &dir,
        "echo '{\"message\":\"No tests found!\"}'\necho '{\"message\":\"Tests failed!\"}' >&2",
        1,
    );
    check_workerd_loads(&bin, &cfg(&dir), &[], &[], &[]).expect("split sentinels = loadable");
}

#[test]
fn stdout_error_rejects_even_when_stderr_is_benign() {
    let dir = tmpdir("outerr");
    let bin = fake_workerd(
        &dir,
        "echo 'parse failed: cfg.capnp:3: bad token'
echo 'Tests failed!' >&2
echo 'No tests found!' >&2",
        1,
    );
    let err = check_workerd_loads(&bin, &cfg(&dir), &[], &[], &[])
        .expect_err("stdout diagnostics must reject");
    assert!(err.contains("parse failed"), "{err}");
}

#[test]
fn argv_isolates_external_addrs_and_disables_tests() {
    // The fake echoes its argv — the check must pass the
    // impossible filter and refuse endpoints, never real addrs.
    let dir = tmpdir("argv");
    let bin = fake_workerd(&dir, "echo \"$@\" >&2", 1);
    let ext = vec![ExternalAddr {
        service: "binding-backend".into(),
        address: "https://real-d1.internal:8443".into(),
    }];
    let err = check_workerd_loads(&bin, &cfg(&dir), &ext, &["--experimental".into()], &[])
        .expect_err("must reject (argv echoed is non-benign)");
    assert!(err.contains("__of_preflight_no_tests__"), "{err}");
    assert!(err.contains("binding-backend=127.0.0.1:1"), "{err}");
    assert!(
        !err.contains("real-d1.internal"),
        "real external addr leaked into argv: {err}"
    );
    assert!(err.contains("--experimental"), "{err}");
}
/// Serializes the two MIG-8 tests that poke the GLOBAL bound —
/// the admission test deliberately saturates it, and the timeout
/// test's 300 ms budget would read the saturation as
/// `AdmissionTimeout` instead of `Timeout`.
static BOUND_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// MIG-8: a wedged `workerd test` is killed + reaped inside the
/// caller's bound — never awaited to natural exit, never left as
/// a stray process holding scratch dirs or (for real workerd) a
/// locked DO SQLite file.
#[test]
fn timeout_kills_and_reaps_the_child() {
    let _g = BOUND_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("tmo");
    let pidfile = dir.join("child.pid");
    // The GRANDchild holds the pipes: `sleep` is forked off the
    // `sh` leader inheriting stdout/stderr — a direct `kill()`
    // alone would leave it alive holding EOF open for 30 s
    // (exactly what the pre-group-kill code did).
    let bin = fake_workerd(
        &dir,
        &format!("sleep 30 & echo $! > {}; wait", pidfile.display()),
        0,
    );
    let t0 = std::time::Instant::now();
    let err = check_workerd_loads_bounded(
        &bin,
        &cfg(&dir),
        &[],
        &[],
        &[],
        &CheckIsolation::default(),
        // MIG-9: 3 s, not 300 ms — the deadline must comfortably
        // exceed cold-spawn latency (fork + script parse + pidfile
        // write) under parallel test load, while staying far below
        // the child's 30 s natural exit so "killed at the bound,
        // not awaited" still holds.
        Duration::from_secs(3),
    )
    .expect_err("sleeping child must time out");
    assert_eq!(err.kind, CheckKind::Timeout, "{err:?}");
    assert!(
        t0.elapsed() < Duration::from_secs(10),
        "child killed, not awaited: {:?}",
        t0.elapsed()
    );
    let pid: i32 = std::fs::read_to_string(&pidfile)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    // The group-killed grandchild may be a zombie for a few ms
    // while init reaps it — poll rather than read liveness once.
    let alive = (0..50).any(|_| {
        let up = std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !up {
            return true; // gone — done polling
        }
        std::thread::sleep(Duration::from_millis(10));
        false
    });
    assert!(alive, "timed-out preflight child pid {pid} must be dead");
}

/// MIG-8: the process-wide bound fails closed — saturate it with
/// hanging checks and a fresh one is refused ADMISSION inside its
/// own budget (typed `AdmissionTimeout`), it never queues forever.
#[test]
fn global_bound_refuses_admission_inside_budget() {
    let _g = BOUND_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("bound");
    let cfgp = cfg(&dir);
    let mut guards = Vec::new();
    let mut marks = Vec::new();
    let mut bins = Vec::new();
    // Release gate: saturating children hold their slot until the
    // test creates this file (hard cap 60 s so a panicking test
    // never strands them) — the hold is event-driven, not a
    // wall-clock `sleep` the assertion has to race.
    let release = dir.join("release");
    for i in 0..MAX_CONCURRENT_CHECKS {
        // Each saturating child drops a marker WHEN it starts —
        // that is the proof its slot is really held (the permit
        // outlives the child inside the check), immune to foreign
        // tests' checks transiently occupying slots.
        let m = dir.join(format!("started-{i}"));
        let bin = dir.join(format!("workerd-{i}"));
        write_executable_script(
            &bin,
            &format!(
                "#!/bin/sh\necho started > {}\nn=0\nwhile [ ! -e {} ] && [ $n -lt 600 ]; do sleep 0.1; n=$((n+1)); done\n",
                m.display(),
                release.display()
            ),
            0o755,
        );
        marks.push(m);
        bins.push(bin);
    }
    for bin in bins {
        let c = cfgp.clone();
        guards.push(std::thread::spawn(move || {
            check_workerd_loads_bounded(
                &bin,
                &c,
                &[],
                &[],
                &[],
                &CheckIsolation::default(),
                Duration::from_secs(30),
            )
        }));
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while !marks.iter().all(|m| m.exists()) {
        assert!(
            Instant::now() < deadline,
            "saturating checks never all spawned — bound={MAX_CONCURRENT_CHECKS}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let bin5 = fake_workerd(&dir, "sleep 5", 0);
    let err = check_workerd_loads_bounded(
        &bin5,
        &cfgp,
        &[],
        &[],
        &[],
        &CheckIsolation::default(),
        Duration::from_millis(400),
    )
    .expect_err("saturated bound must refuse admission");
    assert_eq!(err.kind, CheckKind::AdmissionTimeout, "{err:?}");
    std::fs::write(&release, b"go").unwrap();
    for g in guards {
        let _ = g.join();
    }
}

/// MIG-9: a cancelled check kills AND reaps the process group
/// well inside its deadline — an actor stop/supersede never
/// leaves a `workerd test` orphan holding scratch dirs.
#[test]
fn cancel_kills_and_reaps_the_child_group() {
    let _g = BOUND_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("cncl");
    let pidfile = dir.join("child.pid");
    // Same grandchild-holds-pipes shape as the timeout test: the
    // GROUP must die, not just the leader.
    let bin = fake_workerd(
        &dir,
        &format!("sleep 30 & echo $! > {}; wait", pidfile.display()),
        0,
    );
    let cfgp = cfg(&dir);
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cancel2 = cancel.clone();
    let handle = std::thread::spawn(move || {
        check_workerd_loads_cancellable(
            &bin,
            &cfgp,
            &[],
            &[],
            &[],
            &CheckIsolation::default(),
            Duration::from_secs(30),
            cancel2,
        )
    });
    // Set cancel once the child is provably running (pidfile
    // written), so the kill targets a real group.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !pidfile.exists() {
        assert!(Instant::now() < deadline, "child never started");
        std::thread::sleep(Duration::from_millis(10));
    }
    let t0 = Instant::now();
    cancel.store(true, std::sync::atomic::Ordering::SeqCst);
    let err = handle
        .join()
        .unwrap()
        .expect_err("cancelled check must fail");
    assert_eq!(err.kind, CheckKind::Cancelled, "{err:?}");
    assert!(
        t0.elapsed() + deadline.elapsed() < Duration::from_secs(10),
        "cancel reap must be prompt, not awaited to the 30 s deadline"
    );
    let pid: i32 = std::fs::read_to_string(&pidfile)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let gone = (0..50).any(|_| {
        let up = std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !up {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
        false
    });
    assert!(gone, "cancelled preflight child pid {pid} must be dead");
}

/// Script body for the isolation probes: records the child's
/// credentials, environment, no_new_privs bit and core rlimit,
/// then reports a loadable config.
fn isolation_probe_script(out: &Path) -> String {
    let out = out.display();
    format!(
        "{{ echo \"uid=$(id -u)\"; echo \"groups=$(id -G)\"; env; \
         grep NoNewPrivs /proc/self/status 2>/dev/null; \
         echo \"core=$(ulimit -c)\"; }} > {out}\necho 'No tests found!'"
    )
}

fn launch_env() -> Vec<(String, String)> {
    vec![
        ("PATH".to_string(), "/usr/bin:/bin".to_string()),
        ("OF_PREFLIGHT_ALLOWED".to_string(), "yes".to_string()),
    ]
}

/// The check child gets the launcher's environment allowlist (and
/// nothing inherited from the host), core dumps off and — on
/// Linux — no_new_privs. None of this needs root.
#[test]
fn check_child_gets_launch_env_and_limits() {
    let dir = tmpdir("iso-env");
    let out = dir.join("probe.out");
    let bin = fake_workerd(&dir, &isolation_probe_script(&out), 1);
    let iso = CheckIsolation {
        required: false,
        identity: None,
        rlimits: Default::default(),
        env: Some(launch_env()),
    };
    check_workerd_loads_bounded(
        &bin,
        &cfg(&dir),
        &[],
        &[],
        &[],
        &iso,
        Duration::from_secs(10),
    )
    .expect("probe reports a loadable config");
    let probe = std::fs::read_to_string(&out).expect("probe output");
    assert!(probe.contains("OF_PREFLIGHT_ALLOWED=yes"), "{probe}");
    assert!(
        !probe.contains("CARGO_"),
        "host environment must not reach the check child: {probe}"
    );
    assert!(probe.contains("core=0"), "{probe}");
    #[cfg(target_os = "linux")]
    assert!(
        probe
            .lines()
            .any(|l| l.starts_with("NoNewPrivs:") && l.trim_end().ends_with('1')),
        "{probe}"
    );
}

/// The check runs from the config's directory, so a `PWD` inherited
/// from the caller (or carried by the launch allowlist) would be
/// stale; newer workerd logs that mismatch, which the verdict
/// rejects. The child must not see `PWD` at all. The probe is an
/// awk script so no shell can rewrite `PWD` before it is read.
#[test]
fn check_child_does_not_inherit_stale_pwd() {
    let dir = tmpdir("pwd");
    let bin = dir.join("workerd");
    write_executable_script(
        &bin,
        concat!(
            "#!/usr/bin/awk -f\n",
            "BEGIN {\n",
            "  if (\"PWD\" in ENVIRON) { print \"PWD inherited: \" ENVIRON[\"PWD\"] > \"/dev/stderr\"; exit 2 }\n",
            "  print \"No tests found!\" > \"/dev/stderr\"; exit 1\n",
            "}\n",
        ),
        0o755,
    );
    let iso = CheckIsolation {
        required: false,
        identity: None,
        rlimits: Default::default(),
        env: Some(vec![
            ("PATH".to_string(), "/usr/bin:/bin".to_string()),
            ("PWD".to_string(), "/of-stale-pwd".to_string()),
        ]),
    };
    check_workerd_loads_bounded(
        &bin,
        &cfg(&dir),
        &[],
        &[],
        &[],
        &iso,
        Duration::from_secs(10),
    )
    .expect("stale PWD must not reach the check child");
}

#[cfg(target_os = "linux")]
fn proc_limit(body: &str, label: &str) -> Option<(u64, u64)> {
    let line = body.lines().find(|line| line.starts_with(label))?;
    let rest = line.strip_prefix(label)?;
    let mut fields = rest.split_whitespace();
    let soft = fields.next()?.parse().ok()?;
    let hard = fields.next()?.parse().ok()?;
    Some((soft, hard))
}

#[cfg(target_os = "linux")]
fn inherited_hard_is_at_least(label: &str, needed: u64) -> bool {
    let Ok(body) = std::fs::read_to_string("/proc/self/limits") else {
        return false;
    };
    let Some(line) = body.lines().find(|line| line.starts_with(label)) else {
        return false;
    };
    let mut fields = line
        .strip_prefix(label)
        .unwrap_or_default()
        .split_whitespace();
    let _soft = fields.next();
    match fields.next() {
        Some("unlimited") => true,
        Some(value) => value.parse::<u64>().is_ok_and(|hard| hard >= needed),
        None => false,
    }
}

/// The preflight path applies the explicit rlimit policy it was
/// given. Without a per-tenant identity the per-uid process limit
/// stays inherited, so the probe sees this test process's value.
#[cfg(target_os = "linux")]
#[test]
fn check_child_reports_configured_rlimits() {
    for (label, needed) in [
        ("Max open files", 128),
        ("Max processes", 64),
        ("Max file size", 1024 * 1024),
    ] {
        if !inherited_hard_is_at_least(label, needed) {
            eprintln!("skipping: inherited hard limit for {label} is below {needed}");
            return;
        }
    }
    let dir = tmpdir("iso-rlimits");
    let out = dir.join("probe.out");
    let script = format!(
        "while IFS= read -r line; do echo \"$line\"; done < /proc/self/limits > {}\necho 'No tests found!'",
        out.display()
    );
    let bin = fake_workerd(&dir, &script, 1);
    let iso = CheckIsolation {
        required: false,
        identity: None,
        rlimits: crate::isolation::ProcessRlimits {
            max_open_files: Some(128),
            max_processes: Some(64),
            max_file_size_bytes: Some(1024 * 1024),
        },
        env: Some(launch_env()),
    };
    check_workerd_loads_bounded(
        &bin,
        &cfg(&dir),
        &[],
        &[],
        &[],
        &iso,
        Duration::from_secs(10),
    )
    .expect("probe reports a loadable config");
    let probe = std::fs::read_to_string(&out).expect("probe output");
    assert_eq!(
        proc_limit(&probe, "Max open files"),
        Some((128, 128)),
        "{probe}"
    );
    let inherited = std::fs::read_to_string("/proc/self/limits").expect("own limits");
    assert_eq!(
        proc_limit(&probe, "Max processes"),
        proc_limit(&inherited, "Max processes"),
        "{probe}"
    );
    assert_eq!(
        proc_limit(&probe, "Max file size"),
        Some((1024 * 1024, 1024 * 1024)),
        "{probe}"
    );
}

/// Fail closed: an isolating host that supplies no tenant identity
/// is rejected before anything is spawned.
#[test]
fn required_isolation_without_identity_rejects_before_spawn() {
    let dir = tmpdir("iso-req");
    let marker = dir.join("ran");
    let bin = fake_workerd(
        &dir,
        &format!("touch {}\necho 'No tests found!'", marker.display()),
        1,
    );
    let iso = CheckIsolation {
        required: true,
        identity: None,
        rlimits: Default::default(),
        env: Some(launch_env()),
    };
    let err = check_workerd_loads_bounded(
        &bin,
        &cfg(&dir),
        &[],
        &[],
        &[],
        &iso,
        Duration::from_secs(10),
    )
    .expect_err("missing identity must reject");
    assert_eq!(err.kind, CheckKind::Rejected, "{err:?}");
    assert!(err.detail.contains("no tenant identity"), "{err:?}");
    assert!(!marker.exists(), "the check child must never run");
}

/// An identity this host cannot apply (euid != 0) rejects instead
/// of running the check with host credentials — same contract as
/// the launcher.
#[test]
fn identity_on_non_root_host_rejects() {
    // SAFETY: geteuid(2) has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipping: running as root, the drop would succeed");
        return;
    }
    let dir = tmpdir("iso-nonroot");
    let marker = dir.join("ran");
    let bin = fake_workerd(
        &dir,
        &format!("touch {}\necho 'No tests found!'", marker.display()),
        1,
    );
    let iso = CheckIsolation {
        required: true,
        identity: Some(ProcessIdentity {
            uid: 65_534,
            gid: 65_534,
        }),
        rlimits: Default::default(),
        env: Some(launch_env()),
    };
    let err = check_workerd_loads_bounded(
        &bin,
        &cfg(&dir),
        &[],
        &[],
        &[],
        &iso,
        Duration::from_secs(10),
    )
    .expect_err("non-root host cannot apply the identity");
    assert_eq!(err.kind, CheckKind::Rejected, "{err:?}");
    assert!(err.detail.contains("euid 0"), "{err:?}");
    assert!(!marker.exists(), "the check child must never run");
}

/// As root, the check child runs as the tenant identity: uid/gid
/// dropped, supplementary groups cleared, launch env only,
/// no_new_privs set, core dumps off. Skipped on non-root hosts.
#[cfg(target_os = "linux")]
#[test]
fn check_child_drops_to_tenant_identity_as_root() {
    // SAFETY: geteuid(2) has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping: uid/gid drop needs euid 0");
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let dir = tmpdir("iso-root");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let outdir = dir.join("out");
    std::fs::create_dir_all(&outdir).unwrap();
    std::fs::set_permissions(&outdir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let out = outdir.join("probe.out");
    let bin = fake_workerd(&dir, &isolation_probe_script(&out), 1);
    let config = cfg(&dir);
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o644)).unwrap();
    let iso = CheckIsolation {
        required: true,
        identity: Some(ProcessIdentity {
            uid: 65_534,
            gid: 65_534,
        }),
        rlimits: Default::default(),
        env: Some(launch_env()),
    };
    check_workerd_loads_bounded(&bin, &config, &[], &[], &[], &iso, Duration::from_secs(10))
        .expect("isolated probe reports a loadable config");
    let probe = std::fs::read_to_string(&out).expect("probe output");
    assert!(probe.lines().any(|l| l == "uid=65534"), "{probe}");
    assert!(probe.lines().any(|l| l == "groups=65534"), "{probe}");
    assert!(probe.contains("OF_PREFLIGHT_ALLOWED=yes"), "{probe}");
    assert!(!probe.contains("CARGO_"), "{probe}");
    assert!(probe.contains("core=0"), "{probe}");
    assert!(
        probe
            .lines()
            .any(|l| l.starts_with("NoNewPrivs:") && l.trim_end().ends_with('1')),
        "{probe}"
    );
}
