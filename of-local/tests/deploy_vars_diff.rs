//! Control-plane `of deploy` vars diff, keep_vars, --strict and 409 handling.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

mod cli_support;

use cli_support::*;

struct PlaneState {
    detail: serde_json::Value,
    secret_keys: Vec<String>,
    deploy_statuses: Vec<u16>,
    deploy_bodies: Vec<serde_json::Value>,
    hits: Vec<String>,
}

fn scripted_plane(
    detail: serde_json::Value,
    secret_keys: &[&str],
    deploy_statuses: &[u16],
) -> (String, Arc<Mutex<PlaneState>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let origin = format!("http://{}", listener.local_addr().expect("addr"));
    let state = Arc::new(Mutex::new(PlaneState {
        detail,
        secret_keys: secret_keys.iter().map(|key| (*key).to_string()).collect(),
        deploy_statuses: deploy_statuses.to_vec(),
        deploy_bodies: Vec::new(),
        hits: Vec::new(),
    }));
    let server_state = state.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).is_err() {
                continue;
            }
            let mut content_length = 0usize;
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).unwrap_or(0) == 0 || header.trim().is_empty() {
                    break;
                }
                if let Some((key, value)) = header.split_once(':') {
                    if key.eq_ignore_ascii_case("content-length") {
                        content_length = value.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; content_length];
            let _ = reader.read_exact(&mut body);
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");
            let path = target.split('?').next().unwrap_or("");
            let body_json: serde_json::Value =
                serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
            let worker_path = "/api/v1/cells/local/teams/local/workers/web";
            let (status, payload) = {
                let mut state = server_state.lock().unwrap();
                state.hits.push(format!("{method} {path}"));
                if method == "GET" && path == worker_path {
                    (
                        "200 OK".to_string(),
                        serde_json::json!({"data": state.detail}).to_string(),
                    )
                } else if method == "GET" && path == format!("{worker_path}/workflows") {
                    (
                        "200 OK".to_string(),
                        r#"{"data":{"workflows":[]}}"#.to_string(),
                    )
                } else if method == "GET" && path == format!("{worker_path}/secrets") {
                    (
                        "200 OK".to_string(),
                        serde_json::json!({"data": {"keys": state.secret_keys}}).to_string(),
                    )
                } else if method == "POST" && path == "/api/v1/cells/local/workers" {
                    (
                        "201 Created".to_string(),
                        r#"{"data":{"worker":{"name":"web"}}}"#.to_string(),
                    )
                } else if method == "POST" && path == format!("{worker_path}/deploy-source") {
                    state.deploy_bodies.push(body_json);
                    let status_code = if state.deploy_statuses.len() > 1 {
                        state.deploy_statuses.remove(0)
                    } else {
                        state.deploy_statuses.first().copied().unwrap_or(200)
                    };
                    if status_code == 409 {
                        (
                            "409 Conflict".to_string(),
                            r#"{"error":{"code":"OF_VARS_REVISION_CONFLICT","message":"vars revision changed"}}"#
                                .to_string(),
                        )
                    } else {
                        (
                            "200 OK".to_string(),
                            r#"{"data":{"version":{"versionId":"v-new"},"activated":true,"revision":2}}"#
                                .to_string(),
                        )
                    }
                } else {
                    ("200 OK".to_string(), r#"{"data":{}}"#.to_string())
                }
            };
            let response = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                payload.len()
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    (origin, state)
}

fn write_worker(sandbox: &Sandbox, extra_toml: &str) -> PathBuf {
    let dir = sandbox.path().join("web");
    std::fs::create_dir_all(&dir).expect("worker dir");
    std::fs::write(
        dir.join("wrangler.toml"),
        format!(
            "name = \"web\"\nmain = \"main.js\"\ncompatibility_date = \"2025-01-01\"\nno_bundle = true\n{extra_toml}"
        ),
    )
    .expect("wrangler.toml");
    std::fs::write(dir.join("main.js"), "export default {}\n").expect("main module");
    dir
}

fn write_of_worker(sandbox: &Sandbox, extra_toml: &str) -> PathBuf {
    let dir = sandbox.path().join("web");
    std::fs::create_dir_all(&dir).expect("worker dir");
    std::fs::write(
        dir.join("of.toml"),
        format!(
            "name = \"web\"\nmainModule = \"main.js\"\ncompatibilityDate = \"2025-01-01\"\n{extra_toml}"
        ),
    )
    .expect("of.toml");
    std::fs::write(dir.join("main.js"), "export default {}\n").expect("main module");
    dir
}

fn write_token(sandbox: &Sandbox) -> PathBuf {
    let token = sandbox.path().join("token");
    std::fs::write(&token, "a".repeat(64)).expect("token");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    token
}

fn detail(
    vars: serde_json::Value,
    json_vars: serde_json::Value,
    secrets: &[&str],
) -> serde_json::Value {
    serde_json::json!({
        "worker": {"name": "web", "status": "ACTIVE", "activeVersionId": "v1"},
        "versions": [{
            "versionId": "v1",
            "entrypoint": "main.js",
            "compatibilityDate": "2025-01-01",
            "bindings": [],
            "jsonVars": json_vars,
        }],
        "hostnames": [],
        "vars": vars,
        "jsonVars": json_vars,
        "secretKeys": secrets,
        "varsRevision": 17,
    })
}

fn deploy(sandbox: &Sandbox, plane: &str, token: &Path, dir: &Path, extra: &[&str]) -> Output {
    Command::new(of())
        .arg("deploy")
        .args(["--site", plane, "--cell", "local", "--team", "local"])
        .arg("--token-file")
        .arg(token)
        .args(extra)
        .arg(dir)
        .stdin(Stdio::null())
        .env("OF_CONFIG_HOME", sandbox.config_home())
        .env_remove("OF_PROFILE")
        .env_remove("OF_PLANE_URL")
        .output()
        .expect("run of deploy")
}

#[test]
fn non_interactive_deploy_prints_vars_diff_and_sends_revision() {
    let sandbox = Sandbox::new();
    let dir = write_of_worker(
        &sandbox,
        "\n[vars]\nMODE = \"prod\"\nNEW = \"added\"\n\n[secrets]\nAPI_KEY = \"API_REF\"\n",
    );
    let token = write_token(&sandbox);
    let secrets_file = sandbox.path().join("secrets.env");
    std::fs::write(&secrets_file, "API_REF=super-secret-value\n").expect("secrets file");
    let (plane, state) = scripted_plane(
        detail(
            serde_json::json!({"MODE": "dev", "CONSOLE_ONLY": "console-only"}),
            serde_json::json!({"CONSOLE_NUM": 1}),
            &[],
        ),
        &[],
        &[200],
    );
    let output = deploy(
        &sandbox,
        &plane,
        &token,
        &dir,
        &["--secrets-file", secrets_file.to_str().expect("utf8 path")],
    );
    let stderr = text(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains("will be removed: CONSOLE_ONLY"), "{stderr}");
    assert!(stderr.contains("will be removed: CONSOLE_NUM"), "{stderr}");
    assert!(stderr.contains("will be changed: MODE"), "{stderr}");
    assert!(stderr.contains("will be added: NEW"), "{stderr}");
    assert!(
        stderr.contains("secret missing remotely: API_KEY"),
        "{stderr}"
    );
    assert!(!stderr.contains("super-secret-value"), "{stderr}");
    let state = state.lock().unwrap();
    assert_eq!(state.deploy_bodies.len(), 1);
    let body = &state.deploy_bodies[0];
    assert_eq!(body["expectedVarsRevision"], serde_json::json!(17));
    assert_eq!(body["vars"]["MODE"], "prod");
    assert_eq!(body["vars"]["NEW"], "added");
    assert!(body.get("keepVars").is_none(), "{body}");
}

#[test]
fn strict_fails_on_vars_removal_before_uploading() {
    let sandbox = Sandbox::new();
    let dir = write_worker(&sandbox, "\n[vars]\nMODE = \"prod\"\n");
    let token = write_token(&sandbox);
    let (plane, state) = scripted_plane(
        detail(
            serde_json::json!({"MODE": "dev", "CONSOLE_ONLY": "x"}),
            serde_json::json!({}),
            &[],
        ),
        &[],
        &[200],
    );
    let output = deploy(&sandbox, &plane, &token, &dir, &["--strict"]);
    let stderr = text(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("will be removed: CONSOLE_ONLY"), "{stderr}");
    assert!(stderr.contains("--strict"), "{stderr}");
    let state = state.lock().unwrap();
    assert!(state.deploy_bodies.is_empty(), "{:?}", state.hits);
    assert!(
        !state
            .hits
            .iter()
            .any(|hit| hit == "POST /api/v1/cells/local/workers"),
        "{:?}",
        state.hits
    );
}

#[test]
fn keep_vars_sends_keep_vars_and_keeps_remote_only_vars() {
    let sandbox = Sandbox::new();
    let dir = write_worker(&sandbox, "keep_vars = true\n\n[vars]\nMODE = \"prod\"\n");
    let token = write_token(&sandbox);
    let (plane, state) = scripted_plane(
        detail(
            serde_json::json!({"MODE": "dev", "CONSOLE_ONLY": "keep"}),
            serde_json::json!({}),
            &[],
        ),
        &[],
        &[200],
    );
    let output = deploy(&sandbox, &plane, &token, &dir, &[]);
    let stderr = text(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(!stderr.contains("will be removed"), "{stderr}");
    assert!(stderr.contains("will be changed: MODE"), "{stderr}");
    let state = state.lock().unwrap();
    let body = &state.deploy_bodies[0];
    assert_eq!(body["keepVars"], serde_json::json!(true));
    assert_eq!(body["vars"]["MODE"], "prod");
    assert_eq!(body["vars"].as_object().unwrap().len(), 1);
    assert_eq!(body["expectedVarsRevision"], serde_json::json!(17));
}

#[test]
fn vars_revision_conflict_fails_without_yes_or_tty() {
    for extra in [Vec::<&str>::new(), vec!["--yes"]] {
        let sandbox = Sandbox::new();
        let dir = write_worker(&sandbox, "\n[vars]\nMODE = \"prod\"\n");
        let token = write_token(&sandbox);
        let (plane, state) = scripted_plane(
            detail(
                serde_json::json!({"MODE": "dev"}),
                serde_json::json!({}),
                &[],
            ),
            &[],
            &[409, 200],
        );
        let output = deploy(&sandbox, &plane, &token, &dir, &extra);
        let stderr = text(&output.stderr);
        assert!(!output.status.success(), "{stderr}");
        assert!(stderr.contains("HTTP 409"), "{stderr}");
        assert!(stderr.contains("retry the deploy"), "{stderr}");
        let state = state.lock().unwrap();
        assert_eq!(state.deploy_bodies.len(), 1, "{:?}", state.hits);
        let gets = state
            .hits
            .iter()
            .filter(|hit| hit.as_str() == "GET /api/v1/cells/local/teams/local/workers/web")
            .count();
        assert_eq!(
            gets, 1,
            "conflict must not refetch under --yes/non-TTY: {:?}",
            state.hits
        );
    }
}

#[cfg(unix)]
fn deploy_with_pty(
    sandbox: &Sandbox,
    plane: &str,
    token: &Path,
    dir: &Path,
    extra: &[&str],
    answer: &str,
) -> (std::process::ExitStatus, String) {
    use std::fs::File;
    use std::os::fd::FromRawFd;
    use std::os::unix::process::ExitStatusExt;

    let mut master = -1;
    let mut slave = -1;
    // SAFETY: openpty writes two valid file descriptors into the provided
    // pointers on success; the remaining pointers are null as permitted.
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0, "openpty failed");
    // SAFETY: `master` and `slave` are freshly opened descriptors owned by us.
    let master_file = unsafe { File::from_raw_fd(master) };
    // SAFETY: `slave` is a freshly opened descriptor owned by us.
    let slave_file = unsafe { File::from_raw_fd(slave) };
    let mut command = Command::new(of());
    command
        .arg("deploy")
        .args(["--site", plane, "--cell", "local", "--team", "local"])
        .arg("--token-file")
        .arg(token)
        .args(extra)
        .arg(dir)
        .env("OF_CONFIG_HOME", sandbox.config_home())
        .env_remove("OF_PROFILE")
        .env_remove("OF_PLANE_URL");
    command
        .stdin(Stdio::from(slave_file.try_clone().expect("stdin clone")))
        .stdout(Stdio::from(slave_file.try_clone().expect("stdout clone")))
        .stderr(Stdio::from(slave_file.try_clone().expect("stderr clone")));
    let mut child = command.spawn().expect("spawn of deploy");
    drop(slave_file);
    {
        let mut writer = master_file.try_clone().expect("master write clone");
        writer
            .write_all(answer.as_bytes())
            .expect("write pty answer");
        writer.flush().expect("flush pty answer");
    }
    let status = child.wait().expect("wait of deploy");
    assert!(
        status.code().is_some(),
        "child terminated by signal: {:?}",
        status.signal()
    );
    use std::os::fd::AsRawFd;
    let fd = master_file.as_raw_fd();
    // SAFETY: `fd` is an open descriptor owned by this test; F_GETFL/F_SETFL
    // only toggle O_NONBLOCK so the final drain cannot block on macOS.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        assert!(flags >= 0, "fcntl F_GETFL failed");
        assert!(
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) >= 0,
            "fcntl F_SETFL failed"
        );
    }
    let mut output = Vec::new();
    let mut reader = master_file;
    let mut chunk = [0u8; 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => output.extend_from_slice(&chunk[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(_) => break,
        }
    }
    (status, String::from_utf8_lossy(&output).into_owned())
}

#[cfg(unix)]
#[test]
fn interactive_prompt_blocks_unconfirmed_vars_removal() {
    let sandbox = Sandbox::new();
    let dir = write_worker(&sandbox, "\n[vars]\nMODE = \"prod\"\n");
    let token = write_token(&sandbox);
    let (plane, state) = scripted_plane(
        detail(
            serde_json::json!({"MODE": "dev", "CONSOLE_ONLY": "x"}),
            serde_json::json!({}),
            &[],
        ),
        &[],
        &[200],
    );
    let (status, output) = deploy_with_pty(&sandbox, &plane, &token, &dir, &[], "no\n");
    assert!(!status.success(), "{output}");
    assert!(output.contains("will be removed: CONSOLE_ONLY"), "{output}");
    assert!(output.contains("type 'yes' to continue"), "{output}");
    assert!(output.contains("deploy aborted"), "{output}");
    let state = state.lock().unwrap();
    assert!(state.deploy_bodies.is_empty(), "{:?}", state.hits);
}

#[cfg(unix)]
#[test]
fn interactive_prompt_yes_continues_and_yes_flag_skips_prompt() {
    let sandbox = Sandbox::new();
    let dir = write_worker(&sandbox, "\n[vars]\nMODE = \"prod\"\n");
    let token = write_token(&sandbox);
    let (plane, state) = scripted_plane(
        detail(
            serde_json::json!({"MODE": "dev", "CONSOLE_ONLY": "x"}),
            serde_json::json!({}),
            &[],
        ),
        &[],
        &[200, 200],
    );
    let (status, output) = deploy_with_pty(&sandbox, &plane, &token, &dir, &[], "yes\n");
    assert!(status.success(), "{output}");
    assert!(output.contains("will be removed: CONSOLE_ONLY"), "{output}");
    assert_eq!(state.lock().unwrap().deploy_bodies.len(), 1);

    let (plane, state2) = scripted_plane(
        detail(
            serde_json::json!({"MODE": "dev", "CONSOLE_ONLY": "x"}),
            serde_json::json!({}),
            &[],
        ),
        &[],
        &[200],
    );
    let (status, output) = deploy_with_pty(&sandbox, &plane, &token, &dir, &["--yes"], "");
    assert!(status.success(), "{output}");
    assert!(!output.contains("type 'yes' to continue"), "{output}");
    assert_eq!(state2.lock().unwrap().deploy_bodies.len(), 1);
}
#[cfg(unix)]
#[test]
fn interactive_conflict_refetches_shows_diff_and_reconfirms() {
    let sandbox = Sandbox::new();
    let dir = write_worker(&sandbox, "\n[vars]\nMODE = \"prod\"\n");
    let token = write_token(&sandbox);
    let (plane, state) = scripted_plane(
        detail(
            serde_json::json!({"MODE": "dev", "CONSOLE_ONLY": "x"}),
            serde_json::json!({}),
            &[],
        ),
        &[],
        &[409, 200],
    );
    let (status, output) = deploy_with_pty(&sandbox, &plane, &token, &dir, &[], "yes\nno\n");
    assert!(!status.success(), "{output}");
    assert!(
        output.matches("type 'yes' to continue").count() >= 2,
        "{output}"
    );
    assert!(output.contains("deploy aborted"), "{output}");
    let state = state.lock().unwrap();
    assert_eq!(state.deploy_bodies.len(), 1, "{:?}", state.hits);
    let gets = state
        .hits
        .iter()
        .filter(|hit| hit.as_str() == "GET /api/v1/cells/local/teams/local/workers/web")
        .count();
    assert_eq!(
        gets, 2,
        "conflict must refetch the worker detail: {:?}",
        state.hits
    );
}

#[test]
fn wrangler_keep_vars_is_validated_and_carried_to_meta() {
    for (extra, expected) in [
        ("", false),
        ("keep_vars = true\n", true),
        ("keep_vars = false\n", false),
    ] {
        let sandbox = Sandbox::new();
        let dir = write_worker(&sandbox, extra);
        let (meta, _) = of_local::load_worker_meta(&dir).expect("load worker meta");
        assert_eq!(meta.keep_vars_enabled(), expected, "{extra}");
        let wire = serde_json::to_value(&meta).expect("serialize meta");
        assert!(
            wire.get("keepVars").is_none(),
            "keep_vars must stay out of the wire meta: {wire}"
        );
    }
    let sandbox = Sandbox::new();
    let dir = sandbox.path().join("bad");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("wrangler.toml"),
        "name = \"web\"\nmain = \"main.js\"\ncompatibility_date = \"2025-01-01\"\nkeep_vars = \"yes\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("main.js"), "export default {}\n").unwrap();
    let err = of_local::load_worker_meta(&dir)
        .expect_err("non-boolean keep_vars must fail")
        .to_string();
    assert!(err.contains("OF_CONFIG_INVALID"), "{err}");
    assert!(err.contains("keep_vars"), "{err}");
}
