//! Rolling-upgrade config compatibility: unknown top-level keys a newer
//! control plane may render must not crash-loop an older cell-controller,
//! while every key this binary knows remains strictly typed.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

fn write_config(dir: &Path, extra: &str) -> std::path::PathBuf {
    let token = dir.join("cell-token");
    std::fs::write(&token, "test-cell-token-32bytes-000000000000").expect("token");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600))
            .expect("token mode");
    }
    let state = dir.join("state");
    let text = format!(
        concat!(
            "cell_id = \"c1\"\n",
            "control_plane_url = \"http://127.0.0.1:9\"\n",
            "allow_insecure_http = true\n",
            "token_file = {:?}\n",
            "cron_state_dir = {:?}\n",
            "trusted_keys = []\n",
            "{}\n"
        ),
        token.to_string_lossy(),
        state.to_string_lossy(),
        extra
    );
    let path = dir.join("cell-controller.toml");
    std::fs::write(&path, text).expect("config");
    path
}

fn load(extra: &str) -> Result<cell_controller::prod::ProdConfig, String> {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_config(dir.path(), extra);
    cell_controller::prod::load_config(path.to_str().expect("utf-8 path"))
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    listener.local_addr().expect("local addr").port()
}

fn healthz(port: u16) -> Option<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: probe\r\nConnection: close\r\n\r\n")
        .ok()?;
    let mut buf = String::new();
    stream.read_to_string(&mut buf).ok()?;
    Some(buf)
}

#[test]
fn unknown_top_level_keys_boot_serve_and_are_logged() {
    let dir = tempfile::tempdir().expect("tempdir");
    let port = free_port();
    let path = write_config(
        dir.path(),
        &format!(
            "health_listen = \"127.0.0.1:{port}\"\npoll_interval_secs = 30\nfuture_flag = true\nfuture_limit = 7\n\n[future_section]\nenabled = true\n"
        ),
    );
    let stdout_path = dir.path().join("stdout.log");
    let stderr_path = dir.path().join("stderr.log");
    let stdout = std::fs::File::create(&stdout_path).expect("stdout log");
    let stderr = std::fs::File::create(&stderr_path).expect("stderr log");
    let mut child = Command::new(env!("CARGO_BIN_EXE_cell-controller"))
        .arg(&path)
        .env("RUST_LOG", "warn")
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .expect("spawn cell-controller");

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut served = false;
    let mut last_response = None;
    while Instant::now() < deadline {
        if let Some(response) = healthz(port) {
            if response.starts_with("HTTP/1.1 200") || response.starts_with("HTTP/1.0 200") {
                served = true;
                break;
            }
            last_response = Some(response);
        }
        if child.try_wait().expect("child status").is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    let stderr_text = std::fs::read_to_string(&stderr_path).unwrap_or_default();
    assert!(
        served,
        "cell-controller did not serve /healthz; last={last_response:?}, stderr={stderr_text}"
    );

    let logs = format!(
        "{}{}",
        std::fs::read_to_string(&stdout_path).unwrap_or_default(),
        stderr_text
    );
    assert!(
        logs.contains("ignoring unknown top-level cell-controller config fields"),
        "warning missing from logs: {logs}"
    );
    for field in ["future_flag", "future_limit", "future_section"] {
        assert!(
            logs.contains(field),
            "warning does not name {field}: {logs}"
        );
    }
}

#[test]
fn mistyped_known_field_still_fails_fast() {
    let err = load("poll_interval_secs = \"soon\"").expect_err("mistyped key must fail");
    assert!(err.contains("invalid type"), "unexpected error: {err}");
    assert!(
        err.contains("poll_interval_secs"),
        "error does not identify the mistyped key: {err}"
    );
}

#[test]
fn unknown_nested_field_still_fails_fast() {
    let err = load("[traffic_analytics]\nbogus = 1\n").expect_err("nested typo must fail");
    assert!(err.contains("unknown field"), "unexpected error: {err}");
    assert!(err.contains("bogus"), "error does not name the key: {err}");
}
