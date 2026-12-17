//! T25 (B8) — diagnostics contract tests:
//! L16 bounded/sanitized workerd stderr tail surfaced on launch
//! failure; L13 binding-backend external address present in launch
//! argv; L15/L17 live in supervisor.rs unit tests.

use of_host::launch::{LogTail, LOG_TAIL_CAP};

// ---------- L16: LogTail ----------

#[test]
fn log_tail_retains_bounded_sanitized_text() {
    let tail = LogTail::new(vec![]);
    // Push > cap: the retained text must stay within LOG_TAIL_CAP and
    // keep the NEWEST bytes (drop-oldest).
    for i in 0..2000 {
        tail.push(format!("line-{i:05} padding\r\n").as_bytes());
    }
    let dump = tail.tail_lines(usize::MAX);
    assert!(dump.len() <= LOG_TAIL_CAP, "bounded: {}", dump.len());
    assert!(dump.contains("line-01999"), "keeps newest lines");
    assert!(!dump.contains("line-00000"), "drops oldest");
    // \r → '.', other control chars sanitized.
    assert!(!dump.contains('\r'));
}

#[test]
fn log_tail_redacts_secret_needles() {
    // A real workerd must never leak env secrets into the retained
    // tail — B8's manual stderr capture was the ONLY place the failure
    // reason showed up; making it loggable requires sanitization.
    let tail = LogTail::new(vec!["s3cr3t-v4lue-p4ss".to_string()]);
    tail.push(b"service w1: token s3cr3t-v4lue-p4ss rejected\n");
    tail.push(b"short needle x1 ignored\n");
    let dump = tail.tail_lines(12);
    assert!(dump.contains("***"));
    assert!(!dump.contains("s3cr3t-v4lue-p4ss"), "needle redacted");
}

#[test]
fn log_tail_redacts_short_needles_and_strips_controls() {
    // Regression: a tenant secret shorter than the old 8-byte floor is
    // still secret material and must never reach stderr diagnostics.
    let tail = LogTail::new(vec!["abc".to_string()]);
    tail.push(b"esc \x1b[31mred abc\x07 end\n");
    let dump = tail.tail_lines(4);
    assert!(!dump.contains("abc"), "short needle redacted");
    assert!(dump.contains("red ***"), "surrounding text preserved");
    assert!(!dump.contains('\x1b'), "escape stripped");
    assert!(!dump.contains('\x07'), "bell stripped");
}

#[test]
fn log_tail_ignores_empty_needles() {
    let tail = LogTail::new(vec![String::new()]);
    tail.push(b"empty needle input stays literal\n");
    assert_eq!(tail.tail_lines(2), "empty needle input stays literal");
}

#[test]
fn log_tail_redacts_longest_overlapping_needle_first() {
    let tail = LogTail::new(vec!["abc".to_string(), "abcdef".to_string()]);
    tail.push(b"token abcdef and abc\n");
    let dump = tail.tail_lines(4);
    assert_eq!(dump, "token *** and ***");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn launch_stderr_tail_redacts_seven_byte_secret_from_child_env() {
    use of_host::endpoint::WorkerEndpoint;
    use of_host::launch::{ProcessWorkerdLauncher, WorkerdLauncher};
    use of_host::spec::{ResourceLimits, TenantLaunchSpec};
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    let secret = "q7x9k2z";
    let dir = tempfile::tempdir().expect("tempdir");
    let work_dir = dir.path().join("gen-1");
    std::fs::create_dir(&work_dir).expect("work dir");
    let config_path = work_dir.join("config.json");
    std::fs::write(&config_path, "{}").expect("config");
    let script = work_dir.join("emit-secret.sh");
    std::fs::write(
        &script,
        "#!/bin/sh\nprintf '%s\\n' \"stderr-marker:$SHORT_SECRET\" >&2\nexit 0\n",
    )
    .expect("script");
    let mut permissions = std::fs::metadata(&script)
        .expect("script metadata")
        .permissions();
    permissions.set_mode(0o700);
    std::fs::set_permissions(&script, permissions).expect("script mode");

    let mut env = BTreeMap::new();
    env.insert(
        "SHORT_SECRET".to_string(),
        of_config::SecretValue::new(secret),
    );
    let mut worker_endpoints = BTreeMap::new();
    worker_endpoints.insert(
        "w1".to_string(),
        WorkerEndpoint::Unix(work_dir.join("sock-w1")),
    );
    let spec = TenantLaunchSpec {
        tenant_id: "dummy-tenant".to_string(),
        binary: script,
        config_path,
        config_digest: "stderr-redaction-regression".to_string(),
        work_dir: work_dir.clone(),
        external_addrs: Vec::new(),
        env,
        base_env: BTreeMap::new(),
        images_endpoints: BTreeMap::new(),
        worker_endpoints,
        qconsumer_endpoints: BTreeMap::new(),
        wfops_endpoints: BTreeMap::new(),
        cron_endpoints: BTreeMap::new(),
        wfop_tokens: BTreeMap::new(),
        limits: ResourceLimits::default(),
        heartbeat_endpoint: None,
        waituntil_endpoint: None,
        extra_args: Vec::new(),
        generation: 1,
        isolation: None,
        relaunch: None,
        do_storage: None,
    };

    let mut launched = ProcessWorkerdLauncher::default()
        .launch(&spec)
        .await
        .expect("launch dummy tenant");
    tokio::time::timeout(Duration::from_secs(5), launched.child.wait())
        .await
        .expect("child wait timed out")
        .expect("child wait");
    let tail = launched
        .log_stats
        .stderr_tail
        .as_ref()
        .expect("stderr tail")
        .clone();
    let deadline = Instant::now() + Duration::from_secs(2);
    let dump = loop {
        let dump = tail.tail_lines(4);
        if dump.contains("stderr-marker:") {
            break dump;
        }
        assert!(Instant::now() < deadline, "stderr line was not drained");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert!(
        dump.contains("stderr-marker:***"),
        "redacted stderr marker: {dump}"
    );
    assert!(
        !dump.contains(secret),
        "seven-byte secret leaked into stderr tail: {dump}"
    );
}

#[test]
fn log_tail_tail_lines_returns_last_n() {
    let tail = LogTail::new(vec![]);
    for i in 1..=20 {
        tail.push(format!("l{i}\n").as_bytes());
    }
    let got = tail.tail_lines(3);
    assert_eq!(got, "l18\nl19\nl20");
}
