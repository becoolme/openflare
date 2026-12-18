//! Browser login must validate local credential storage before registration.

mod cli_support;
use cli_support::*;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

#[derive(Clone)]
struct BrowserLoginPlane {
    origin: String,
    requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    registration_ports: std::sync::Arc<std::sync::Mutex<Vec<u16>>>,
}

fn read_browser_plane_request(
    reader: &mut std::io::BufReader<std::net::TcpStream>,
) -> Option<(String, String, Vec<u8>)> {
    use std::io::{BufRead, Read};
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 {
        return None;
    }
    let mut content_length = 0usize;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).ok()? == 0 || header.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = vec![0u8; content_length];
    reader.read_exact(&mut body).ok()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.split('?').next().unwrap_or("").to_string();
    Some((method, path, body))
}

/// Minimal plane and console origin for a real CLI browser-login run. It
/// records request order, captures the loopback callback port from the
/// registration body, and implements every endpoint `cmd_login` needs.
fn browser_login_plane() -> BrowserLoginPlane {
    use std::io::{BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let origin = format!("http://{}", listener.local_addr().expect("addr"));
    let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let registration_ports = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let server_requests = requests.clone();
    let server_ports = registration_ports.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let Ok(cloned) = stream.try_clone() else {
                continue;
            };
            let mut reader = BufReader::new(cloned);
            let Some((method, path, body)) = read_browser_plane_request(&mut reader) else {
                continue;
            };
            server_requests
                .lock()
                .unwrap()
                .push(format!("{method} {path}"));
            let body_json: serde_json::Value =
                serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
            let (status, payload) = match (method.as_str(), path.as_str()) {
                ("GET", "/healthz") => ("200 OK", serde_json::json!({"ok": true}).to_string()),
                ("POST", "/api/v1/cli-auth/requests") => {
                    if let Some(port) = body_json["port"].as_u64() {
                        server_ports.lock().unwrap().push(port as u16);
                    }
                    (
                        "200 OK",
                        serde_json::json!({
                            "data": {
                                "id": "abcdefghijklmnopqrstuv",
                                "expiresInSeconds": 30,
                            }
                        })
                        .to_string(),
                    )
                }
                ("POST", "/api/v1/cli-auth/exchange") => (
                    "200 OK",
                    serde_json::json!({
                        "data": {
                            "token": "a".repeat(64),
                            "expiresAt": "2099-01-01T00:00:00.000Z",
                        }
                    })
                    .to_string(),
                ),
                ("GET", "/api/v1/identity") => (
                    "200 OK",
                    serde_json::json!({"data": {"login": "admin", "authType": "master"}})
                        .to_string(),
                ),
                ("GET", "/api/v1/cells") => (
                    "200 OK",
                    serde_json::json!({"data": {"cells": [{"cellId": "local"}]}}).to_string(),
                ),
                ("GET", "/api/v1/teams") => (
                    "200 OK",
                    serde_json::json!({"data": {"teams": [{"teamId": "acme"}]}}).to_string(),
                ),
                _ => (
                    "404 Not Found",
                    r#"{"error":{"code":"NOT_FOUND","message":"not found"}}"#.to_string(),
                ),
            };
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                    payload.len()
                )
                .as_bytes(),
            );
        }
    });
    BrowserLoginPlane {
        origin,
        requests,
        registration_ports,
    }
}

fn write_fake_browser_opener(sandbox: &Sandbox) -> (PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let bin = sandbox.path().join("fake-opener-bin");
    std::fs::create_dir(&bin).expect("fake opener bin");
    let log = sandbox.path().join("browser-opener.log");
    for name in ["open", "xdg-open"] {
        let script = bin.join(name);
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"$OPENER_LOG\"\n",
        )
        .expect("fake opener script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("fake opener mode");
    }
    (bin, log)
}

fn spawn_browser_login_with_fake_opener(
    sandbox: &Sandbox,
    plane: &BrowserLoginPlane,
    opener_bin: &Path,
    opener_log: &Path,
) -> Child {
    let mut path_entries = vec![opener_bin.to_path_buf()];
    if let Some(path) = std::env::var_os("PATH") {
        path_entries.extend(std::env::split_paths(&path));
    }
    let child_path = std::env::join_paths(path_entries).expect("child PATH");
    Command::new(of())
        .arg("login")
        .arg("--browser")
        .args(["--console-url", &plane.origin, "--profile", "browser"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("OF_CONFIG_HOME", sandbox.config_home())
        .env("OPENER_LOG", opener_log)
        .env("PATH", child_path)
        .env_remove("OF_PLANE_URL")
        .env_remove("OF_CONSOLE_URL")
        .spawn()
        .expect("spawn of login")
}

fn wait_child_output(mut child: Child, timeout: Duration) -> Output {
    let deadline = Instant::now() + timeout;
    loop {
        if child.try_wait().expect("try_wait").is_some() {
            return child.wait_with_output().expect("wait for of login");
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            return child.wait_with_output().expect("wait for killed of login");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn wait_for_opened_auth_url(opener_log: &Path) -> Option<reqwest::Url> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(log) = std::fs::read_to_string(opener_log) {
            if let Some(line) = log.lines().next() {
                return Some(reqwest::Url::parse(line).expect("auth URL"));
            }
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn complete_browser_callback(plane: &BrowserLoginPlane, auth_url: &reqwest::Url) {
    use std::io::{Read, Write};
    let state = auth_url
        .query_pairs()
        .find(|(key, _)| key == "state")
        .map(|(_, value)| value.into_owned())
        .expect("auth URL state");
    let port = plane
        .registration_ports
        .lock()
        .unwrap()
        .first()
        .copied()
        .expect("registration callback port");
    let mut socket = std::net::TcpStream::connect(("127.0.0.1", port)).expect("callback connect");
    socket
        .write_all(
            format!(
                "GET /callback?state={state}&code=one-time-code HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .expect("callback write");
    let mut response = String::new();
    socket
        .read_to_string(&mut response)
        .expect("callback response");
    assert!(response.contains("200 OK"), "{response}");
}

fn run_successful_browser_login(sandbox: &Sandbox) -> (Output, BrowserLoginPlane, PathBuf) {
    let plane = browser_login_plane();
    let (opener_bin, opener_log) = write_fake_browser_opener(sandbox);
    let mut child = spawn_browser_login_with_fake_opener(sandbox, &plane, &opener_bin, &opener_log);
    let Some(auth_url) = wait_for_opened_auth_url(&opener_log) else {
        let _ = child.kill();
        let output = child.wait_with_output().expect("wait for failed login");
        panic!(
            "browser opener was not called; stdout: {} stderr: {}",
            text(&output.stdout),
            text(&output.stderr)
        );
    };
    complete_browser_callback(&plane, &auth_url);
    let output = wait_child_output(child, Duration::from_secs(5));
    (output, plane, opener_log)
}

fn run_rejected_browser_login(sandbox: &Sandbox) -> (Output, BrowserLoginPlane, PathBuf) {
    let plane = browser_login_plane();
    let (opener_bin, opener_log) = write_fake_browser_opener(sandbox);
    let child = spawn_browser_login_with_fake_opener(sandbox, &plane, &opener_bin, &opener_log);
    let output = wait_child_output(child, Duration::from_secs(3));
    (output, plane, opener_log)
}

fn assert_browser_login_never_started(
    output: &Output,
    plane: &BrowserLoginPlane,
    opener_log: &Path,
) {
    let stderr = text(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        plane.requests.lock().unwrap().is_empty(),
        "login reached the plane before rejecting the config store: {:?}",
        plane.requests.lock().unwrap()
    );
    assert!(
        !opener_log.exists() || std::fs::read_to_string(opener_log).unwrap().is_empty(),
        "browser opener ran before rejecting the config store"
    );
}

#[test]
fn browser_login_rejects_loose_config_dir_before_network_or_browser() {
    use std::os::unix::fs::PermissionsExt;
    let sandbox = Sandbox::new();
    let config_home = sandbox.config_home();
    std::fs::create_dir(&config_home).expect("config home");
    std::fs::set_permissions(&config_home, std::fs::Permissions::from_mode(0o755))
        .expect("loosen config home");
    let (output, plane, opener_log) = run_rejected_browser_login(&sandbox);
    let stderr = text(&output.stderr);
    assert_browser_login_never_started(&output, &plane, &opener_log);
    assert!(
        stderr.contains(&config_home.display().to_string()),
        "{stderr}"
    );
    assert!(stderr.contains("mode 0755"), "{stderr}");
    assert!(
        stderr.contains(&format!("chmod 700 {}", config_home.display())),
        "{stderr}"
    );
    assert!(!config_home.join("config.json").exists());
}

#[test]
fn browser_login_rejects_loose_config_file_before_network_or_browser() {
    use std::os::unix::fs::PermissionsExt;
    let sandbox = Sandbox::new();
    let config_home = sandbox.config_home();
    std::fs::create_dir(&config_home).expect("config home");
    std::fs::set_permissions(&config_home, std::fs::Permissions::from_mode(0o700))
        .expect("private config home");
    let config_path = config_home.join("config.json");
    std::fs::write(&config_path, r#"{"schemaVersion":1,"profiles":{}}"#).expect("config file");
    std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o644))
        .expect("loosen config file");
    let (output, plane, opener_log) = run_rejected_browser_login(&sandbox);
    let stderr = text(&output.stderr);
    assert_browser_login_never_started(&output, &plane, &opener_log);
    assert!(
        stderr.contains(&config_path.display().to_string()),
        "{stderr}"
    );
    assert!(stderr.contains("mode 0644"), "{stderr}");
    assert!(
        stderr.contains(&format!("chmod 600 {}", config_path.display())),
        "{stderr}"
    );
}

#[test]
fn browser_login_missing_and_private_config_dirs_succeed() {
    use std::os::unix::fs::PermissionsExt;
    for precreate in [false, true] {
        let sandbox = Sandbox::new();
        let config_home = sandbox.config_home();
        if precreate {
            std::fs::create_dir(&config_home).expect("config home");
            std::fs::set_permissions(&config_home, std::fs::Permissions::from_mode(0o700))
                .expect("private config home");
        }
        let (output, plane, opener_log) = run_successful_browser_login(&sandbox);
        let stderr = text(&output.stderr);
        assert!(
            output.status.success(),
            "precreate={precreate} stderr: {stderr}"
        );
        let stdout: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("login JSON output");
        assert_eq!(stdout["profile"].as_str(), Some("browser"));
        assert_eq!(stdout["cellId"].as_str(), Some("local"));
        assert_eq!(stdout["teamId"].as_str(), Some("acme"));

        let config_path = config_home.join("config.json");
        let dir_mode = std::fs::metadata(&config_home)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let file_mode = std::fs::metadata(&config_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "precreate={precreate}");
        assert_eq!(file_mode, 0o600, "precreate={precreate}");
        let config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&config_path).unwrap()).expect("config JSON");
        assert_eq!(
            config["profiles"]["browser"]["token"].as_str(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );

        let requests = plane.requests.lock().unwrap();
        assert_eq!(
            requests.as_slice(),
            [
                "GET /healthz",
                "POST /api/v1/cli-auth/requests",
                "POST /api/v1/cli-auth/exchange",
                "GET /api/v1/identity",
                "GET /api/v1/cells",
                "GET /api/v1/teams",
            ],
            "precreate={precreate}"
        );
        drop(requests);
        assert_eq!(
            std::fs::read_to_string(&opener_log)
                .unwrap()
                .lines()
                .count(),
            1,
            "precreate={precreate}"
        );
    }
}
