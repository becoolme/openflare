//! Control-plane deploy carries the bundled entry source map in the
//! version-upload body and honors `upload_source_maps = false`.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

mod cli_support;

use cli_support::*;

fn scripted_plane() -> (String, Arc<Mutex<Vec<serde_json::Value>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let origin = format!("http://{}", listener.local_addr().expect("addr"));
    let deploys = Arc::new(Mutex::new(Vec::new()));
    let server_deploys = deploys.clone();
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
            let path = parts.next().unwrap_or("").split('?').next().unwrap_or("");
            let body_json: serde_json::Value =
                serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
            let worker_path = "/api/v1/cells/local/teams/local/workers/web";
            let (status, payload) = if method == "GET" && path == worker_path {
                (
                    "404 Not Found",
                    r#"{"error":{"code":"NOT_FOUND","message":"not found"}}"#.to_string(),
                )
            } else if method == "POST" && path == "/api/v1/cells/local/workers" {
                (
                    "201 Created",
                    r#"{"data":{"worker":{"name":"web"}}}"#.to_string(),
                )
            } else if method == "POST" && path == format!("{worker_path}/deploy-source") {
                server_deploys.lock().unwrap().push(body_json);
                (
                    "200 OK",
                    r#"{"data":{"version":{"versionId":"v-new"},"activated":true,"revision":2}}"#
                        .to_string(),
                )
            } else {
                ("200 OK", r#"{"data":{}}"#.to_string())
            };
            let response = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                payload.len()
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    (origin, deploys)
}

fn write_worker(sandbox: &Sandbox, upload_source_maps: Option<bool>) -> PathBuf {
    let dir = sandbox.path().join("web");
    std::fs::create_dir_all(dir.join("src")).expect("worker dir");
    let opt_out = match upload_source_maps {
        Some(value) => format!("upload_source_maps = {value}\n"),
        None => String::new(),
    };
    std::fs::write(
        dir.join("wrangler.toml"),
        format!(
            "name = \"web\"\nmain = \"src/index.ts\"\ncompatibility_date = \"2026-01-01\"\nminify = true\n{opt_out}"
        ),
    )
    .expect("wrangler.toml");
    std::fs::write(
        dir.join("src/helper.ts"),
        "export function helper(x: number): number {\n  return x + 1;\n}\n",
    )
    .expect("helper");
    std::fs::write(
        dir.join("src/index.ts"),
        "import { helper } from './helper';\nexport default {\n  fetch() { return new Response(String(helper(1))) }\n};\n",
    )
    .expect("main");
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

fn deploy(sandbox: &Sandbox, plane: &str, token: &Path, dir: &Path) -> Output {
    Command::new(of())
        .arg("deploy")
        .args(["--site", plane, "--cell", "local", "--team", "local"])
        .arg("--token-file")
        .arg(token)
        .arg(dir)
        .stdin(Stdio::null())
        .env("OF_CONFIG_HOME", sandbox.config_home())
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost")
        .env_remove("OF_PROFILE")
        .env_remove("OF_PLANE_URL")
        .output()
        .expect("run of deploy")
}

fn deploy_once(upload_source_maps: Option<bool>) -> serde_json::Value {
    let sandbox = Sandbox::new();
    let dir = write_worker(&sandbox, upload_source_maps);
    let token = write_token(&sandbox);
    let (plane, deploys) = scripted_plane();
    let output = deploy(&sandbox, &plane, &token, &dir);
    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        text(&output.stdout),
        text(&output.stderr)
    );
    let requests = deploys.lock().unwrap();
    assert_eq!(requests.len(), 1, "{requests:?}");
    requests[0].clone()
}

#[test]
fn deploy_source_uploads_hidden_entry_source_map() {
    let body = deploy_once(None);
    let text = body["sourceMap"]["text"].as_str().expect("sourceMap.text");
    of_local::source_map::validate_source_map_text(text).unwrap();
    let map: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(map["version"], 3);
    assert_eq!(map["file"], "index.ts");
    assert!(map.get("sections").is_none());
    let sources: Vec<&str> = map["sources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s.as_str())
        .collect();
    assert!(
        sources.iter().any(|s| s.ends_with("index.ts")),
        "{sources:?}"
    );
    assert!(
        sources.iter().any(|s| s.ends_with("helper.ts")),
        "{sources:?}"
    );
    let main = body["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"] == "src/index.ts")
        .expect("main module");
    let code = main["text"].as_str().unwrap();
    assert!(!code.contains("sourceMappingURL"), "{code}");
}

#[test]
fn deploy_source_honors_upload_source_maps_false() {
    let body = deploy_once(Some(false));
    assert!(body.get("sourceMap").is_none(), "{body:?}");
}
