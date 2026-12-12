//! Regression test for #552: an environment proxy must never receive
//! the control-plane bearer token.
//!
//! A plaintext-HTTP loopback profile (`http://127.0.0.1:<port>`) is the
//! one shape `validate_plane_url` accepts without TLS, on the premise
//! that the traffic never leaves the machine. reqwest's default system
//! proxy selection breaks that premise when `HTTP_PROXY`/`ALL_PROXY`
//! is set and `NO_PROXY` does not cover the loopback host: the request
//! (bearer header included) goes to the proxy in plaintext.
//!
//! This test plants a recording dummy proxy in the environment, builds
//! a `PlaneClient` for a dummy loopback plane, and asserts the plane
//! receives the bearer token directly while the proxy receives
//! nothing. The fixture is entirely local: two ephemeral loopback
//! listeners, no deployed endpoint, no real credential.
//!
//! The whole file is intentionally a single test: it mutates the
//! process-global proxy environment, which `PlaneClient::new` reads
//! at build time. Keeping it in its own test binary isolates that
//! mutation from the rest of the suite.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use of_local::plane::{PlaneClient, PlaneProfile};

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Restore-on-drop guard for one environment variable.
struct EnvVarGuard {
    key: &'static str,
    previous: Option<std::ffi::OsString>,
}

impl EnvVarGuard {
    fn set(key: &'static str, value: &str) -> Self {
        let previous = std::env::var_os(key);
        std::env::set_var(key, value);
        Self { key, previous }
    }

    fn remove(key: &'static str) -> Self {
        let previous = std::env::var_os(key);
        std::env::remove_var(key);
        Self { key, previous }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        match &self.previous {
            Some(value) => std::env::set_var(self.key, value),
            None => std::env::remove_var(self.key),
        }
    }
}

/// Read one HTTP request head (plus any content-length body) as text.
async fn read_request(socket: &mut tokio::net::TcpStream) -> String {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), socket.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(head_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let len = head
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if buf.len() >= head_end + 4 + len {
                        break;
                    }
                }
            }
            Ok(Err(_)) => break,
        }
    }
    String::from_utf8_lossy(&buf).to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_plane_client_never_sends_bearer_token_to_env_proxy() {
    use tokio::io::AsyncWriteExt;

    // Dummy plane: two requests (one REST, one SSE), recorded heads.
    let plane_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plane_addr = plane_listener.local_addr().unwrap();
    let plane_heads: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let plane_seen = Arc::clone(&plane_heads);
    let plane_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut socket, _) = plane_listener.accept().await.unwrap();
            let head = read_request(&mut socket).await;
            let is_sse = head.to_ascii_lowercase().contains("text/event-stream");
            plane_seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(head);
            let response = if is_sse {
                let body = "data: {\"ok\":true}\n\n";
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
            } else {
                let body = r#"{"data":{"ok":true}}"#;
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
            };
            let _ = socket.write_all(response.as_bytes()).await;
        }
    });

    // Dummy proxy: records anything it receives and refuses it. If the
    // client honoured the environment proxy, the bearer token would
    // land in `proxy_heads` in plaintext.
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_heads: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let proxy_seen = Arc::clone(&proxy_heads);
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = proxy_listener.accept().await else {
                break;
            };
            let head = read_request(&mut socket).await;
            proxy_seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(head);
            let _ = socket
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                )
                .await;
        }
    });

    // Point every proxy variable at the dummy proxy and make sure
    // NO_PROXY cannot rescue the loopback host.
    let proxy_url = format!("http://{proxy_addr}");
    let mut guards: Vec<EnvVarGuard> = Vec::new();
    for key in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        guards.push(EnvVarGuard::set(key, &proxy_url));
    }
    for key in ["NO_PROXY", "no_proxy"] {
        guards.push(EnvVarGuard::set(key, "unrelated.invalid"));
    }
    // reqwest honours the CGI guard: an uppercase HTTP_PROXY is ignored
    // when REQUEST_METHOD is present.
    guards.push(EnvVarGuard::remove("REQUEST_METHOD"));

    let profile = PlaneProfile {
        url: format!("http://{plane_addr}"),
        token: TOKEN.to_string(),
        cell_id: Some("local".into()),
        team_id: Some("local".into()),
    };
    let client = PlaneClient::new(&profile).unwrap();
    // The proxy configuration is captured when the client is built;
    // restore the environment before issuing requests.
    drop(guards);

    let value = client.get("/api/v1/identity").await.unwrap();
    assert_eq!(value["ok"], true);

    let sse = client.open_sse("/api/v1/events", None).await.unwrap();
    let sse_body = sse.text().await.unwrap();
    assert!(
        sse_body.contains("\"ok\":true"),
        "unexpected SSE body: {sse_body}"
    );

    // Timeout-guarded so a client that wrongly waits on the proxy
    // fails fast instead of hanging the suite.
    tokio::time::timeout(Duration::from_secs(5), plane_task)
        .await
        .expect("plane did not receive both requests")
        .unwrap();

    let heads = plane_heads
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert_eq!(heads.len(), 2, "plane should receive REST and SSE requests");
    for head in heads.iter() {
        let lower = head.to_ascii_lowercase();
        assert!(
            lower.contains(&format!("authorization: bearer {TOKEN}")),
            "plane request missing bearer token:\n{head}"
        );
    }
    drop(heads);

    let leaked = proxy_heads
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert!(
        leaked.is_empty(),
        "environment proxy received plane traffic (bearer token would leak): {leaked:?}"
    );
    proxy_task.abort();
}
