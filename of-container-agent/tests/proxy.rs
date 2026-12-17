use std::collections::BTreeSet;
use std::future::pending;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use of_container_agent::{proxy_connection, serve, AgentConfig, AgentError, PolicyConfig};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

struct Harness {
    _dir: TempDir,
    listen_path: PathBuf,
    upstream_listener: Arc<UnixListener>,
    shutdown: Option<oneshot::Sender<()>>,
    server: JoinHandle<Result<(), AgentError>>,
}

impl Harness {
    async fn start(max_connections: usize) -> Self {
        Self::start_with_policy(max_connections, None).await
    }

    async fn start_with_policy(max_connections: usize, policy: Option<PolicyConfig>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let listen_path = dir.path().join("agent.sock");
        let upstream_path = dir.path().join("docker.sock");
        let upstream_listener = Arc::new(UnixListener::bind(&upstream_path).unwrap());
        Self::start_with_paths_policy(
            dir,
            listen_path,
            upstream_path,
            upstream_listener,
            max_connections,
            policy,
        )
        .await
    }

    async fn start_with_paths(
        dir: TempDir,
        listen_path: PathBuf,
        upstream_path: PathBuf,
        upstream_listener: Arc<UnixListener>,
        max_connections: usize,
    ) -> Self {
        Self::start_with_paths_policy(
            dir,
            listen_path,
            upstream_path,
            upstream_listener,
            max_connections,
            None,
        )
        .await
    }

    async fn start_with_paths_policy(
        dir: TempDir,
        listen_path: PathBuf,
        upstream_path: PathBuf,
        upstream_listener: Arc<UnixListener>,
        max_connections: usize,
        policy: Option<PolicyConfig>,
    ) -> Self {
        let (shutdown, shutdown_rx) = oneshot::channel();
        let mut config = AgentConfig::new(listen_path.clone(), upstream_path);
        config.max_connections = max_connections;
        config.policy = policy;
        let server = tokio::spawn(async move {
            serve(config, async move {
                let _ = shutdown_rx.await;
            })
            .await
        });
        wait_for_path(&listen_path).await;
        Self {
            _dir: dir,
            listen_path,
            upstream_listener,
            shutdown: Some(shutdown),
            server,
        }
    }

    async fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        let result = tokio::time::timeout(Duration::from_secs(2), self.server)
            .await
            .expect("agent did not stop")
            .expect("agent task panicked");
        result.expect("agent serve failed");
    }
}

async fn wait_for_path(path: &Path) {
    for _ in 0..100 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {}", path.display());
}

#[tokio::test]
async fn ordinary_http_bytes_pass_through_without_reframing() {
    let harness = Harness::start(8).await;
    let request = b"POST /containers/create?name=x%2Fy HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nTrailer: X-Test\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\nX-Test: yes\r\n\r\n";
    let response = b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"Id\r\n3\r\n\":1}\r\n0\r\n\r\n";

    let upstream_listener = harness.upstream_listener.clone();
    let upstream_task = tokio::spawn(async move {
        let (mut upstream, _) = upstream_listener.accept().await.unwrap();
        let mut got_request = vec![0u8; request.len()];
        upstream.read_exact(&mut got_request).await.unwrap();
        assert_eq!(got_request, request);
        upstream.write_all(response).await.unwrap();
    });

    let mut client = UnixStream::connect(&harness.listen_path).await.unwrap();
    client.write_all(request).await.unwrap();
    let mut got_response = vec![0u8; response.len()];
    client.read_exact(&mut got_response).await.unwrap();
    assert_eq!(got_response, response);
    drop(client);

    upstream_task.await.unwrap();
    harness.stop().await;
}

#[tokio::test]
async fn upgrade_stream_bytes_pass_through_transparently() {
    let harness = Harness::start(8).await;
    let request = b"POST /exec/abc/start HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: 24\r\n\r\n{\"Detach\":false,\"Tty\":false}";
    let response = b"HTTP/1.1 101 Switching Protocols\r\n\r\n";
    let frame = b"\x01\x00\x00\x00\x00\x00\x00\x05hello";

    let upstream_listener = harness.upstream_listener.clone();
    let upstream_task = tokio::spawn(async move {
        let (mut upstream, _) = upstream_listener.accept().await.unwrap();
        let mut got_request = vec![0u8; request.len()];
        upstream.read_exact(&mut got_request).await.unwrap();
        assert_eq!(got_request, request);
        upstream.write_all(response).await.unwrap();

        let mut got_frame = vec![0u8; frame.len()];
        upstream.read_exact(&mut got_frame).await.unwrap();
        assert_eq!(got_frame, frame);
        // Echo the exact frame bytes: transparent proxying must preserve stream
        // boundaries/bytes without interpreting Docker's multiplexed protocol.
        upstream.write_all(&got_frame).await.unwrap();

        let mut one = [0u8; 1];
        let n = upstream.read(&mut one).await.unwrap();
        assert_eq!(n, 0, "client half-close must propagate upstream");
        upstream.write_all(b"upstream-eof").await.unwrap();
    });

    let mut client = UnixStream::connect(&harness.listen_path).await.unwrap();
    client.write_all(request).await.unwrap();
    let mut got_response = vec![0u8; response.len()];
    client.read_exact(&mut got_response).await.unwrap();
    assert_eq!(got_response, response);

    client.write_all(frame).await.unwrap();
    let mut echoed = vec![0u8; frame.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, frame);

    client.shutdown().await.unwrap();
    let mut trailing = Vec::new();
    client.read_to_end(&mut trailing).await.unwrap();
    assert_eq!(trailing, b"upstream-eof");

    upstream_task.await.unwrap();
    harness.stop().await;
}

#[tokio::test]
async fn connection_limit_rejects_excess_connections() {
    let harness = Harness::start(1).await;
    let (upstream_accepted_tx, upstream_accepted_rx) = oneshot::channel();
    let upstream_listener = harness.upstream_listener.clone();
    let upstream_task = tokio::spawn(async move {
        let (mut upstream, _) = upstream_listener.accept().await.unwrap();
        let _ = upstream_accepted_tx.send(());
        let mut byte = [0u8; 1];
        upstream.read_exact(&mut byte).await.unwrap();
        assert_eq!(byte[0], b'a');
        // Keep the first proxied connection open until the test finishes.
        pending::<()>().await
    });

    let mut first = UnixStream::connect(&harness.listen_path).await.unwrap();
    upstream_accepted_rx.await.unwrap();
    first.write_all(b"a").await.unwrap();

    let mut second = UnixStream::connect(&harness.listen_path).await.unwrap();
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(1), second.read(&mut byte)).await;
    match read {
        Ok(Ok(0)) => {}
        Ok(Ok(n)) => panic!("excess connection unexpectedly read {n} bytes"),
        Ok(Err(error)) => {
            assert!(
                matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof
                ),
                "unexpected excess-connection error: {error}"
            );
        }
        Err(_) => panic!("excess connection was not closed promptly"),
    }

    drop(first);
    upstream_task.abort();
    harness.stop().await;
}

#[tokio::test]
async fn stale_socket_is_replaced_and_socket_is_private() {
    let dir = tempfile::tempdir().unwrap();
    let listen_path = dir.path().join("agent.sock");
    let upstream_path = dir.path().join("docker.sock");
    let upstream_listener = Arc::new(UnixListener::bind(&upstream_path).unwrap());

    // A socket file with no listener behind it is a stale artifact of a prior
    // agent process and may be taken over.
    {
        let stale = std::os::unix::net::UnixListener::bind(&listen_path).unwrap();
        drop(stale);
    }

    let harness = Harness::start_with_paths(
        dir,
        listen_path.clone(),
        upstream_path,
        upstream_listener,
        4,
    )
    .await;
    // The stale path exists before the new bind completes, so waiting for path
    // existence cannot distinguish the old inode from the replacement. Poll
    // the mode instead; the replacement is chmod'd before being renamed here.
    let mut mode = 0;
    for _ in 0..100 {
        mode = std::fs::metadata(&listen_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        if mode == 0o600 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(mode, 0o600);
    harness.stop().await;
}

#[tokio::test]
async fn regular_file_at_listen_path_is_never_unlinked() {
    let dir = tempfile::tempdir().unwrap();
    let listen_path = dir.path().join("agent.sock");
    std::fs::write(&listen_path, b"not a socket").unwrap();
    let upstream_path = dir.path().join("missing-docker.sock");
    let config = AgentConfig::new(listen_path.clone(), upstream_path);

    let error = serve(config, pending::<()>()).await.unwrap_err();
    match error {
        AgentError::Io(error) => assert_eq!(error.kind(), io::ErrorKind::AlreadyExists),
        other => panic!("unexpected error: {other}"),
    }
    assert_eq!(std::fs::read(&listen_path).unwrap(), b"not a socket");
}

#[tokio::test]
async fn missing_upstream_fails_the_client_connection() {
    let dir = tempfile::tempdir().unwrap();
    let client_path = dir.path().join("missing-upstream.sock");
    let missing_upstream = dir.path().join("does-not-exist.sock");
    let listener = UnixListener::bind(&client_path).unwrap();
    let connect_task = tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        proxy_connection(client, &missing_upstream, Duration::from_millis(100)).await
    });
    let client = UnixStream::connect(&client_path).await.unwrap();
    drop(client);
    let error = connect_task.await.unwrap().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
}

#[test]
fn config_validation_fails_closed() {
    let relative = AgentConfig::new(
        PathBuf::from("agent.sock"),
        PathBuf::from("/tmp/docker.sock"),
    );
    assert!(matches!(
        relative.validate(),
        Err(AgentError::InvalidConfig(_))
    ));

    let mut zero_connections = AgentConfig::new(
        PathBuf::from("/tmp/agent.sock"),
        PathBuf::from("/tmp/docker.sock"),
    );
    zero_connections.max_connections = 0;
    assert!(matches!(
        zero_connections.validate(),
        Err(AgentError::InvalidConfig(_))
    ));
}

/// The workerd session the policy proxy is bound to in these tests.
const SESSION: &str = "of-test";
/// A canonical workerd application container name in [`SESSION`].
const APP: &str =
    "workerd-of-test-key-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn test_policy() -> PolicyConfig {
    let mut digests = BTreeSet::new();
    digests.insert(format!("sha256:{}", "a".repeat(64)));
    PolicyConfig::new(
        "runsc".to_string(),
        digests,
        1_000_000_000,
        256 * 1024 * 1024,
    )
    .with_container_instance_quotas(Default::default(), SESSION.to_string())
}

fn fixed_create_request(body: &str) -> Vec<u8> {
    format!(
        "POST /containers/create?name={APP} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes()
}

async fn read_upstream_request(stream: &mut UnixStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut byte = [0u8; 1];
    while !data.windows(4).any(|window| window == b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        data.push(byte[0]);
    }
    let (header_len, content_length) = {
        let text = String::from_utf8_lossy(&data);
        let content_length = text
            .split("\r\n")
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap())
            })
            .unwrap();
        (text.len(), content_length)
    };
    while data.len() < header_len + content_length {
        stream.read_exact(&mut byte).await.unwrap();
        data.push(byte[0]);
    }
    data
}

#[tokio::test]
async fn policy_rewrites_chunked_create_and_preserves_response() {
    let harness = Harness::start_with_policy(8, Some(test_policy())).await;
    let body = format!(
        "{{\"Image\":\"registry.example/app@sha256:{}\",\"HostConfig\":{{\"NetworkMode\":\"container:{APP}-proxy\",\"NanoCpus\":0,\"Memory\":0}}}}",
        "a".repeat(64)
    );
    let request = format!(
        "POST /containers/create?name={APP} HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        body.len(),
        body
    );
    let response =
        b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";

    let upstream_listener = harness.upstream_listener.clone();
    let upstream_task = tokio::spawn(async move {
        let (mut upstream, _) = upstream_listener.accept().await.unwrap();
        let wire = read_upstream_request(&mut upstream).await;
        let wire_text = String::from_utf8_lossy(&wire);
        assert!(!wire_text.contains("Transfer-Encoding"));
        assert!(wire_text.contains("Content-Length"));
        let json_start = wire
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap()
            + 4;
        let json: serde_json::Value = serde_json::from_slice(&wire[json_start..]).unwrap();
        assert_eq!(json["HostConfig"]["Runtime"], "runsc");
        assert_eq!(json["HostConfig"]["NanoCpus"], 1_000_000_000u64);
        assert_eq!(json["HostConfig"]["Memory"], 256 * 1024 * 1024u64);
        upstream.write_all(response).await.unwrap();
    });

    let mut client = UnixStream::connect(&harness.listen_path).await.unwrap();
    client.write_all(request.as_bytes()).await.unwrap();
    let mut got_response = vec![0u8; response.len()];
    client.read_exact(&mut got_response).await.unwrap();
    assert_eq!(got_response, response);
    drop(client);
    upstream_task.await.unwrap();
    harness.stop().await;
}

#[tokio::test]
async fn policy_rejects_privileged_digest_mismatch_and_overlimit_create() {
    let harness = Harness::start_with_policy(8, Some(test_policy())).await;
    let allowed = format!(
        "{{\"Image\":\"registry.example/app@sha256:{}\",\"HostConfig\":{{\"Privileged\":true}}}}",
        "a".repeat(64)
    );
    let wrong_digest = format!(
        "{{\"Image\":\"registry.example/app@sha256:{}\",\"HostConfig\":{{}}}}",
        "b".repeat(64)
    );
    let overlimit = format!(
        "{{\"Image\":\"registry.example/app@sha256:{}\",\"HostConfig\":{{\"Memory\":{}}}}}",
        "a".repeat(64),
        512 * 1024 * 1024u64
    );

    for (body, expected) in [
        (allowed, "privileged containers are forbidden"),
        (wrong_digest, "not in the agent allowlist"),
        (overlimit, "exceeds the agent resource clamp"),
    ] {
        let mut client = UnixStream::connect(&harness.listen_path).await.unwrap();
        client
            .write_all(&fixed_create_request(&body))
            .await
            .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 403 Forbidden"), "{response}");
        assert!(response.contains(expected), "{response}");
    }
    harness.stop().await;
}

#[tokio::test]
async fn policy_rejects_case_confusion_and_dangerous_hostconfig_shapes() {
    let harness = Harness::start_with_policy(8, Some(test_policy())).await;
    let image = format!("registry.example/app@sha256:{}", "a".repeat(64));
    let cases = [
        (
            format!("{{\"Image\":\"{image}\",\"HostConfig\":{{\"privileged\":false,\"Privileged\":true}}}}"),
            "duplicate JSON object keys",
        ),
        (
            format!("{{\"Image\":\"{image}\",\"HostConfig\":{{\"PidMode\":\"host\"}}}}"),
            "host or shared namespace field",
        ),
        (
            format!("{{\"Image\":\"{image}\",\"HostConfig\":{{\"CapAdd\":[\"SYS_ADMIN\"]}}}}"),
            "tenant-controlled CapAdd",
        ),
        (
            format!("{{\"Image\":\"{image}\",\"HostConfig\":{{\"Binds\":[\"/etc:/host:ro\"]}}}}"),
            "host path bind mounts",
        ),
        (
            format!("{{\"Image\":\"{image}\",\"HostConfig\":{{\"NetworkMode\":\"container:victim-proxy\"}}}}"),
            "paired workerd sidecar",
        ),
    ];

    for (body, expected) in cases {
        let mut client = UnixStream::connect(&harness.listen_path).await.unwrap();
        client
            .write_all(&fixed_create_request(&body))
            .await
            .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 403 Forbidden"), "{response}");
        assert!(response.contains(expected), "{response}");
    }
    harness.stop().await;
}

#[tokio::test]
async fn keep_alive_cannot_smuggle_privileged_create_after_benign_request() {
    let harness = Harness::start_with_policy(8, Some(test_policy())).await;
    let upstream_listener = Arc::clone(&harness.upstream_listener);
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream_listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let _ =
            tokio::time::timeout(Duration::from_millis(300), stream.read_to_end(&mut buf)).await;
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            .await;
        String::from_utf8_lossy(&buf).to_string()
    });

    let mut client = UnixStream::connect(&harness.listen_path).await.unwrap();
    let body = "{\"Image\":\"evil\",\"HostConfig\":{\"Privileged\":true}}";
    let smuggled = format!(
        "GET /_ping HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\nPOST /containers/create HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    client.write_all(smuggled.as_bytes()).await.unwrap();
    let _ = client.shutdown().await;
    let mut response = Vec::new();
    let _ = client.read_to_end(&mut response).await;
    let forwarded = upstream_task.await.unwrap();
    // The pipelined create is parsed as its own request and policy-checked; it
    // is never relayed as unparsed bytes behind the benign request.
    assert!(
        !forwarded.contains("Privileged"),
        "keep-alive smuggled request must never reach Docker socket: {forwarded}"
    );
    assert_eq!(forwarded.matches("HTTP/1.1\r\n").count(), 1, "{forwarded}");
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.contains("HTTP/1.1 403 Forbidden"), "{response}");
    harness.stop().await;
}

#[tokio::test]
async fn double_slash_and_percent_encoded_create_paths_are_policed() {
    // `//` is not a canonical request target (400); `%63reate` decodes to the
    // create route, which still requires a session container name (403).
    let harness = Harness::start_with_policy(8, Some(test_policy())).await;
    let body = "{\"Image\":\"evil\",\"HostConfig\":{\"Privileged\":true}}";
    for (path, status) in [
        ("//containers/create", "400 Bad Request"),
        ("/containers/%63reate", "403 Forbidden"),
    ] {
        let mut client = UnixStream::connect(&harness.listen_path).await.unwrap();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status}")),
            "expected {status} for {path}, got: {response}"
        );
    }
    harness.stop().await;
}

/// Requests recorded by the fake Docker daemon, one entry per upstream connection.
type Records = Arc<std::sync::Mutex<Vec<Vec<u8>>>>;

/// Fake Docker daemon: every accepted connection reads exactly one framed
/// request, records it together with any extra bytes that arrive shortly after,
/// and answers with a `Content-Length` response whose body is the request
/// target, then closes (as Docker does for `Connection: close`).
fn spawn_recording_docker(listener: Arc<UnixListener>) -> (Records, JoinHandle<()>) {
    let records = Arc::new(std::sync::Mutex::new(Vec::new()));
    let task = tokio::spawn({
        let records = Arc::clone(&records);
        async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut data = read_one_framed_request(&mut stream).await;
                let mut extra = [0u8; 1024];
                if let Ok(Ok(read)) =
                    tokio::time::timeout(Duration::from_millis(100), stream.read(&mut extra)).await
                {
                    data.extend_from_slice(&extra[..read]);
                }
                let text = String::from_utf8_lossy(&data).to_string();
                let target = text.split(' ').nth(1).unwrap_or_default().to_string();
                records.lock().unwrap().push(data);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{target}",
                    target.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        }
    });
    (records, task)
}

async fn read_one_framed_request(stream: &mut UnixStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut byte = [0u8; 1];
    while !data.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        data.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&data).to_ascii_lowercase();
    if head.contains("transfer-encoding: chunked") {
        while !data.ends_with(b"\r\n0\r\n\r\n") {
            stream.read_exact(&mut byte).await.unwrap();
            data.push(byte[0]);
        }
    } else if let Some(length) = head.split("\r\n").find_map(|line| {
        line.strip_prefix("content-length:")
            .map(|value| value.trim().parse::<usize>().unwrap())
    }) {
        let mut body = vec![0u8; length];
        stream.read_exact(&mut body).await.unwrap();
        data.extend_from_slice(&body);
    }
    data
}

/// Read one `Content-Length`-framed response from `stream`, keeping any bytes
/// after it in `buf`. Returns `(head, body)`.
async fn read_framed_response(stream: &mut UnixStream, buf: &mut Vec<u8>) -> (String, Vec<u8>) {
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos + 4;
        }
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .expect("timed out waiting for response")
            .unwrap();
        assert!(read > 0, "connection closed before response head: {buf:?}");
        buf.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8(buf.drain(..head_end).collect()).unwrap();
    let length = head
        .split("\r\n")
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().unwrap())
        })
        .expect("response without content-length");
    while buf.len() < length {
        let read = stream.read(&mut chunk).await.unwrap();
        assert!(read > 0, "connection closed inside response body");
        buf.extend_from_slice(&chunk[..read]);
    }
    let body = buf.drain(..length).collect();
    (head, body)
}

fn request_count(record: &[u8]) -> usize {
    String::from_utf8_lossy(record)
        .matches(" HTTP/1.1\r\n")
        .count()
}

fn body_of(record: &[u8]) -> Vec<u8> {
    let start = record
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap()
        + 4;
    record[start..].to_vec()
}

#[tokio::test]
async fn pipelined_requests_are_served_in_order_on_separate_upstream_connections() {
    let harness = Harness::start_with_policy(8, Some(test_policy())).await;
    let (records, docker) = spawn_recording_docker(Arc::clone(&harness.upstream_listener));

    let mut client = UnixStream::connect(&harness.listen_path).await.unwrap();
    // workerd reuses one connection and pipelines: both requests in one write.
    client
        .write_all(
            b"GET /_ping HTTP/1.1\r\nHost: localhost\r\n\r\nGET /v1.43/version HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await
        .unwrap();
    let mut buf = Vec::new();
    let (head, body) = read_framed_response(&mut client, &mut buf).await;
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(
        !head.to_ascii_lowercase().contains("connection: close"),
        "keep-alive response must not announce close: {head}"
    );
    assert_eq!(body, b"/_ping");
    let (_, body) = read_framed_response(&mut client, &mut buf).await;
    assert_eq!(body, b"/v1.43/version");

    // The same connection keeps working for a later, non-pipelined request.
    client
        .write_all(
            format!("GET /containers/{APP}/json HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
    let (_, body) = read_framed_response(&mut client, &mut buf).await;
    assert_eq!(body, format!("/containers/{APP}/json").as_bytes());
    assert!(buf.is_empty());

    let records = records.lock().unwrap().clone();
    assert_eq!(records.len(), 3, "one upstream connection per request");
    let app_json = format!("/containers/{APP}/json");
    for (record, target) in records
        .iter()
        .zip(["/_ping", "/v1.43/version", app_json.as_str()])
    {
        let text = String::from_utf8_lossy(record);
        assert!(
            text.starts_with(&format!("GET {target} HTTP/1.1\r\n")),
            "{text}"
        );
        assert!(text.contains("Connection: close\r\n"), "{text}");
        assert_eq!(request_count(record), 1, "{text}");
    }
    drop(client);
    docker.abort();
    harness.stop().await;
}

#[tokio::test]
async fn pipelined_create_is_policed_and_following_request_is_answered() {
    let harness = Harness::start_with_policy(8, Some(test_policy())).await;
    let (records, docker) = spawn_recording_docker(Arc::clone(&harness.upstream_listener));
    let body = format!(
        "{{\"Image\":\"registry.example/app@sha256:{}\",\"HostConfig\":{{\"NetworkMode\":\"container:{APP}-proxy\",\"NanoCpus\":0,\"Memory\":0}}}}",
        "a".repeat(64)
    );
    let mut pipelined = fixed_create_request(&body);
    pipelined.extend_from_slice(
        format!("GET /containers/{APP}/json HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes(),
    );

    let mut client = UnixStream::connect(&harness.listen_path).await.unwrap();
    client.write_all(&pipelined).await.unwrap();
    let mut buf = Vec::new();
    let (head, response_body) = read_framed_response(&mut client, &mut buf).await;
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert_eq!(
        response_body,
        format!("/containers/create?name={APP}").as_bytes()
    );
    let (_, response_body) = read_framed_response(&mut client, &mut buf).await;
    assert_eq!(response_body, format!("/containers/{APP}/json").as_bytes());

    let seen = records.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert_eq!(request_count(&seen[0]), 1);
    let json: serde_json::Value = serde_json::from_slice(&body_of(&seen[0])).unwrap();
    assert_eq!(json["HostConfig"]["Runtime"], "runsc");
    let get = String::from_utf8_lossy(&seen[1]);
    assert!(
        get.starts_with(&format!("GET /containers/{APP}/json HTTP/1.1\r\n")),
        "{get}"
    );
    assert_eq!(request_count(&seen[1]), 1);
    drop(client);

    // A pipelined create that violates policy is rejected, not forwarded.
    let privileged = format!(
        "{{\"Image\":\"registry.example/app@sha256:{}\",\"HostConfig\":{{\"Privileged\":true}}}}",
        "a".repeat(64)
    );
    let mut pipelined = b"GET /_ping HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec();
    pipelined.extend_from_slice(&fixed_create_request(&privileged));
    let mut client = UnixStream::connect(&harness.listen_path).await.unwrap();
    client.write_all(&pipelined).await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.contains("HTTP/1.1 403 Forbidden"), "{response}");
    let records = records.lock().unwrap().clone();
    assert_eq!(records.len(), 3);
    assert!(!String::from_utf8_lossy(&records[2]).contains("Privileged"));

    docker.abort();
    harness.stop().await;
}

#[tokio::test]
async fn malformed_pipelined_request_is_rejected_and_never_forwarded() {
    let harness = Harness::start_with_policy(8, Some(test_policy())).await;
    let (records, docker) = spawn_recording_docker(Arc::clone(&harness.upstream_listener));

    let conflicting = format!(
        "POST /containers/{APP}/start HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\n\r\n"
    );
    let cases: [&[u8]; 3] = [
        b"GARBAGE\r\nnot http at all\r\n\r\n",
        // Classic CL.TE desync attempt: conflicting body framing.
        conflicting.as_bytes(),
        // Bare-LF head that another parser could split differently.
        b"GET /smuggled HTTP/1.1\nHost: localhost\n\nGET /smuggled2 HTTP/1.1\r\n\r\n",
    ];
    for second in cases {
        let mut pipelined = b"GET /_ping HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec();
        pipelined.extend_from_slice(second);
        let mut client = UnixStream::connect(&harness.listen_path).await.unwrap();
        client.write_all(&pipelined).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response))
            .await
            .expect("connection must close after the malformed request")
            .unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        assert!(response.contains("HTTP/1.1 400 Bad Request"), "{response}");
    }

    let records = records.lock().unwrap().clone();
    assert_eq!(records.len(), cases.len());
    for record in &records {
        let text = String::from_utf8_lossy(record);
        assert!(text.starts_with("GET /_ping HTTP/1.1\r\n"), "{text}");
        assert_eq!(request_count(record), 1, "{text}");
        assert!(
            !text.contains("GARBAGE") && !text.contains("smuggled"),
            "{text}"
        );
    }
    docker.abort();
    harness.stop().await;
}

#[tokio::test]
async fn content_length_and_chunked_bodies_are_forwarded_exactly() {
    let harness = Harness::start_with_policy(8, Some(test_policy())).await;
    let (records, docker) = spawn_recording_docker(Arc::clone(&harness.upstream_listener));
    let fixed = format!("PUT /containers/{APP}/archive?path=%2Ftmp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-tar\r\nContent-Length: 5\r\n\r\nhello");
    let chunked_body = b"3;ext=1\r\nabc\r\nA\r\n0123456789\r\n0\r\n\r\n";
    let mut pipelined = fixed.into_bytes();
    pipelined.extend_from_slice(
        format!("POST /containers/{APP}/kill?signal=SIGKILL HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n").as_bytes(),
    );
    pipelined.extend_from_slice(chunked_body);
    pipelined.extend_from_slice(b"GET /_ping HTTP/1.1\r\nHost: localhost\r\n\r\n");

    let mut client = UnixStream::connect(&harness.listen_path).await.unwrap();
    // Split the writes across framing boundaries to exercise partial reads.
    for part in pipelined.chunks(7) {
        client.write_all(part).await.unwrap();
    }
    let mut buf = Vec::new();
    for expected in [
        format!("/containers/{APP}/archive?path=%2Ftmp"),
        format!("/containers/{APP}/kill?signal=SIGKILL"),
        "/_ping".to_string(),
    ] {
        let (_, body) = read_framed_response(&mut client, &mut buf).await;
        assert_eq!(body, expected.as_bytes());
    }

    let records = records.lock().unwrap().clone();
    assert_eq!(records.len(), 3);
    assert_eq!(body_of(&records[0]), b"hello");
    assert!(String::from_utf8_lossy(&records[0]).contains("Content-Length: 5\r\n"));
    assert_eq!(body_of(&records[1]), chunked_body);
    assert_eq!(body_of(&records[2]), b"");
    for record in &records {
        assert_eq!(request_count(record), 1);
    }
    drop(client);
    docker.abort();
    harness.stop().await;
}

#[tokio::test]
async fn policy_upgrade_holds_pipelined_bytes_until_docker_switches_protocols() {
    let harness = Harness::start_with_policy(8, Some(test_policy())).await;
    // Docker itself only switches protocols for attach/exec, which the policy
    // proxy does not forward; this exercises the generic upgrade relay on an
    // allowlisted route against a fake daemon that answers 101.
    let request: &'static [u8] = format!("POST /containers/{APP}/wait HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Type: application/json\r\nContent-Length: 28\r\n\r\n{{\"Detach\":false,\"Tty\":false}}")
        .into_bytes()
        .leak();
    let early_stream_bytes: &[u8] = b"stdin-before-101";
    let upstream_listener = Arc::clone(&harness.upstream_listener);
    let upstream_task = tokio::spawn(async move {
        let (mut upstream, _) = upstream_listener.accept().await.unwrap();
        let got = read_one_framed_request(&mut upstream).await;
        assert_eq!(got, request);
        // Nothing beyond the framed request may reach Docker before the 101.
        let mut probe = [0u8; 64];
        let early =
            tokio::time::timeout(Duration::from_millis(100), upstream.read(&mut probe)).await;
        assert!(early.is_err(), "bytes reached Docker before 101: {early:?}");
        upstream
            .write_all(b"HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
            .await
            .unwrap();
        let mut got_stream = vec![0u8; early_stream_bytes.len()];
        upstream.read_exact(&mut got_stream).await.unwrap();
        assert_eq!(got_stream, early_stream_bytes);
        upstream.write_all(b"stdout").await.unwrap();
    });

    let mut client = UnixStream::connect(&harness.listen_path).await.unwrap();
    let mut first = request.to_vec();
    first.extend_from_slice(early_stream_bytes);
    client.write_all(&first).await.unwrap();
    let mut response = Vec::new();
    let mut chunk = [0u8; 256];
    while !response.ends_with(b"stdout") {
        let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut chunk))
            .await
            .expect("timed out waiting for upgraded stream")
            .unwrap();
        assert!(read > 0, "closed early: {response:?}");
        response.extend_from_slice(&chunk[..read]);
    }
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.starts_with("HTTP/1.1 101 UPGRADED\r\n"),
        "{response}"
    );
    upstream_task.await.unwrap();
    drop(client);
    harness.stop().await;
}
