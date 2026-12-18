//! `of deploy` shape-drift warning against an existing control-plane worker.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod cli_support;

use cli_support::*;

#[derive(Clone)]
enum PlaneWorker {
    Missing,
    Existing(serde_json::Value),
}

struct PlaneState {
    worker: PlaneWorker,
    deploy_requests: Vec<serde_json::Value>,
    warning_before_deploy: Option<bool>,
}

fn scripted_plane(
    worker: PlaneWorker,
    warning_gate: Option<Arc<AtomicBool>>,
) -> (String, Arc<Mutex<PlaneState>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let origin = format!("http://{}", listener.local_addr().expect("addr"));
    let state = Arc::new(Mutex::new(PlaneState {
        worker,
        deploy_requests: Vec::new(),
        warning_before_deploy: None,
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
            let status;
            let payload;
            if method == "GET" && path == worker_path {
                match &server_state.lock().unwrap().worker {
                    PlaneWorker::Missing => {
                        status = "404 Not Found";
                        payload =
                            r#"{"error":{"code":"NOT_FOUND","message":"not found"}}"#.to_string();
                    }
                    PlaneWorker::Existing(detail) => {
                        status = "200 OK";
                        payload = serde_json::json!({"data": detail}).to_string();
                    }
                }
            } else if method == "GET" && path == format!("{worker_path}/workflows") {
                status = "200 OK";
                payload = r#"{"data":{"workflows":[]}}"#.to_string();
            } else if method == "POST" && path == "/api/v1/cells/local/workers" {
                status = "201 Created";
                payload = r#"{"data":{"worker":{"name":"web"}}}"#.to_string();
            } else if method == "POST" && path == format!("{worker_path}/deploy-source") {
                if let Some(gate) = &warning_gate {
                    // A warning printed before the upload lets the reader
                    // thread set the gate almost immediately; a warning
                    // emitted after the upload times out and records false.
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while !gate.load(Ordering::SeqCst) && Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    let mut state = server_state.lock().unwrap();
                    state.warning_before_deploy = Some(gate.load(Ordering::SeqCst));
                    state.deploy_requests.push(body_json);
                } else {
                    server_state.lock().unwrap().deploy_requests.push(body_json);
                }
                status = "200 OK";
                payload =
                    r#"{"data":{"version":{"versionId":"v-new"},"activated":true,"revision":2}}"#
                        .to_string();
            } else {
                status = "200 OK";
                payload = r#"{"data":{}}"#.to_string();
            }
            let response = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                payload.len()
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    (origin, state)
}

fn write_worker(sandbox: &Sandbox, name: &str, main: &str, body: &str) -> PathBuf {
    let dir = sandbox.path().join(name);
    std::fs::create_dir_all(dir.join(main).parent().expect("main parent")).expect("worker dir");
    std::fs::write(
        dir.join("of.toml"),
        format!("name = \"{name}\"\nmainModule = \"{main}\"\ncompatibilityDate = \"2024-09-25\"\n"),
    )
    .expect("of.toml");
    std::fs::write(dir.join(main), body).expect("main module");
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

fn deploy_with_args(
    sandbox: &Sandbox,
    plane: &str,
    token: &Path,
    dir: &Path,
    extra: &[&str],
) -> Output {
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

fn deploy(sandbox: &Sandbox, plane: &str, token: &Path, dir: &Path) -> Output {
    deploy_with_args(sandbox, plane, token, dir, &[])
}

fn existing_detail(worker: serde_json::Value, versions: serde_json::Value) -> PlaneWorker {
    PlaneWorker::Existing(serde_json::json!({
        "worker": worker,
        "versions": versions,
        "hostnames": [],
    }))
}

#[test]
fn deploy_warns_before_upload_when_entrypoint_and_bindings_diverge() {
    let sandbox = Sandbox::new();
    let dir = write_worker(
        &sandbox,
        "web",
        "src/index.js",
        "export default { fetch() { return new Response('local') } }\n",
    );
    let token = write_token(&sandbox);
    let warning_seen = Arc::new(AtomicBool::new(false));
    let (plane, state) = scripted_plane(
        existing_detail(
            serde_json::json!({"name": "web", "status": "ACTIVE", "activeVersionId": "v1"}),
            serde_json::json!([{
                "versionId": "v1",
                "entrypoint": "src/api.ts",
                "compatibilityDate": "2024-09-25",
                "bindings": [{"name": "OLD_DATA", "type": "KV"}],
            }]),
        ),
        Some(warning_seen.clone()),
    );
    let mut child = Command::new(of())
        .arg("deploy")
        .args(["--site", &plane, "--cell", "local", "--team", "local"])
        .arg("--token-file")
        .arg(&token)
        .arg(&dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("OF_CONFIG_HOME", sandbox.config_home())
        .env_remove("OF_PROFILE")
        .env_remove("OF_PLANE_URL")
        .spawn()
        .expect("spawn of deploy");
    let stderr_pipe = child.stderr.take().expect("stderr pipe");
    let gate = warning_seen.clone();
    let stderr_reader = std::thread::spawn(move || {
        let mut collected = Vec::new();
        let mut reader = BufReader::new(stderr_pipe);
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            if line.contains("of: warning:") {
                gate.store(true, Ordering::SeqCst);
            }
            collected.extend_from_slice(line.as_bytes());
        }
        text(&collected)
    });
    let output = child.wait_with_output().expect("wait of deploy");
    let stderr = stderr_reader.join().expect("stderr reader");
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains("of: warning: worker 'web' already exists with a different shape"),
        "{stderr}"
    );
    assert!(
        stderr.contains("entrypoint src/api.ts vs local src/index.js"),
        "{stderr}"
    );
    assert!(stderr.contains("bindings disjoint"), "{stderr}");
    assert!(
        stderr.contains("if this is not your project, stop now"),
        "{stderr}"
    );
    {
        let state = state.lock().unwrap();
        assert_eq!(
            state.warning_before_deploy,
            Some(true),
            "upload preceded warning"
        );
        assert_eq!(state.deploy_requests.len(), 1);
    }
}

#[test]
fn deploy_over_matching_shape_is_quiet() {
    let sandbox = Sandbox::new();
    let dir = write_worker(
        &sandbox,
        "web",
        "src/index.js",
        "export default { fetch() { return new Response('local') } }\n",
    );
    std::fs::write(
        dir.join("of.toml"),
        "name = \"web\"\nmainModule = \"src/index.js\"\ncompatibilityDate = \"2024-09-25\"\n\n[vars]\nMODE = \"prod\"\n",
    )
    .expect("of.toml");
    let token = write_token(&sandbox);
    let (plane, state) = scripted_plane(
        existing_detail(
            serde_json::json!({"name": "web", "status": "ACTIVE", "activeVersionId": "v1"}),
            serde_json::json!([{
                "versionId": "v1",
                "entrypoint": "src/index.js",
                "compatibilityDate": "2024-09-25",
                "bindings": [],
            }]),
        ),
        None,
    );
    let output = deploy_with_args(&sandbox, &plane, &token, &dir, &["--var", "EXTRA:1"]);
    let stderr = text(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        !stderr.contains("already exists with a different shape"),
        "{stderr}"
    );
    let state = state.lock().unwrap();
    assert_eq!(state.deploy_requests.len(), 1);
    assert_eq!(state.deploy_requests[0]["vars"]["EXTRA"], "1");
}

#[test]
fn first_deploy_and_never_deployed_worker_are_quiet() {
    let sandbox = Sandbox::new();
    let dir = write_worker(
        &sandbox,
        "web",
        "src/index.js",
        "export default { fetch() { return new Response('local') } }\n",
    );
    let token = write_token(&sandbox);

    let (plane, state) = scripted_plane(PlaneWorker::Missing, None);
    let first = deploy(&sandbox, &plane, &token, &dir);
    let stderr = text(&first.stderr);
    assert!(first.status.success(), "{stderr}");
    assert!(
        !stderr.contains("already exists with a different shape"),
        "{stderr}"
    );
    assert_eq!(state.lock().unwrap().deploy_requests.len(), 1);

    let (plane, state) = scripted_plane(
        existing_detail(
            serde_json::json!({"name": "web", "status": "ACTIVE", "activeVersionId": null}),
            serde_json::json!([]),
        ),
        None,
    );
    let second = deploy(&sandbox, &plane, &token, &dir);
    let stderr = text(&second.stderr);
    assert!(second.status.success(), "{stderr}");
    assert!(
        !stderr.contains("already exists with a different shape"),
        "{stderr}"
    );
    assert_eq!(state.lock().unwrap().deploy_requests.len(), 1);
}
