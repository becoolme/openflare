use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use of_container_agent::{
    serve, AgentConfig, AgentError, LeaseWatchConfig, ReaperConfig, ReaperControlConfig,
};
use sha2::Sha256;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const SESSION: &str = "test-session";
const UNIQUE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ACTOR: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

#[derive(Clone, Default)]
struct DockerState {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Default)]
struct Inner {
    containers: HashMap<String, bool>,
    stop_calls: Vec<String>,
}

impl DockerState {
    fn insert_running(&self, name: &str) {
        self.inner
            .lock()
            .unwrap()
            .containers
            .insert(name.to_string(), true);
    }

    fn stop_calls(&self) -> Vec<String> {
        self.inner.lock().unwrap().stop_calls.clone()
    }
}

fn control_auth() -> of_container_agent::ControlAuthConfig {
    of_container_agent::ControlAuthConfig {
        tenant_id: "tenant:test".to_string(),
        secret: of_securefs::parse_service_secret(
            b"0123456789abcdef0123456789abcdef",
            of_securefs::SecretPurpose::ServiceHmac,
        )
        .unwrap(),
    }
}

struct ReaperHarness {
    _dir: TempDir,
    control_path: PathBuf,
    state: DockerState,
    shutdown: Option<oneshot::Sender<()>>,
    server: JoinHandle<Result<(), AgentError>>,
    docker_task: JoinHandle<()>,
}

impl ReaperHarness {
    async fn start(initial_running: &[&str], timeout_ms: u64) -> Self {
        Self::start_with_lease(initial_running, timeout_ms, None).await
    }

    async fn start_with_lease(
        initial_running: &[&str],
        timeout_ms: u64,
        lease_watch: Option<LeaseWatchConfig>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let listen_path = dir.path().join("agent.sock");
        let control_path = dir.path().join("control.sock");
        let upstream_path = dir.path().join("docker.sock");
        let upstream_listener = UnixListener::bind(&upstream_path).unwrap();
        let state = DockerState::default();
        for name in initial_running {
            state.insert_running(name);
        }
        let docker_state = state.clone();
        let docker_task = tokio::spawn(async move {
            loop {
                let (stream, _) = upstream_listener.accept().await.unwrap();
                let state = docker_state.clone();
                tokio::spawn(async move {
                    handle_docker_control_connection(stream, state).await;
                });
            }
        });

        let (shutdown, shutdown_rx) = oneshot::channel();
        let mut config = AgentConfig::new(listen_path.clone(), upstream_path);
        config.reaper = Some(ReaperConfig {
            control: Some(ReaperControlConfig {
                listen_path: control_path.clone(),
                inactivity_timeout: Duration::from_millis(timeout_ms),
                max_body_bytes: 1024,
                auth: control_auth(),
            }),
            session_id: SESSION.to_string(),
            sweep_interval: Duration::from_millis(20),
            stop_grace_seconds: 1,
            lease_watch,
        });
        let server = tokio::spawn(async move {
            serve(config, async move {
                let _ = shutdown_rx.await;
            })
            .await
        });
        wait_for_path(&control_path).await;
        Self {
            _dir: dir,
            control_path,
            state,
            shutdown: Some(shutdown),
            server,
            docker_task,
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
        self.docker_task.abort();
    }
}

async fn handle_docker_control_connection(mut stream: UnixStream, state: DockerState) {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await.unwrap_or(0) == 0 {
            return;
        }
        head.push(byte[0]);
        if head.len() > 16 * 1024 {
            return;
        }
    }
    let head = String::from_utf8_lossy(&head).to_string();
    let target = head.split_whitespace().nth(1).unwrap_or_default();
    if target.starts_with("/containers/json?") {
        let body = {
            let inner = state.inner.lock().unwrap();
            let entries = inner
                .containers
                .iter()
                .map(|(name, running)| {
                    format!(
                        "{{\"Id\":\"id-{name}\",\"Names\":[\"/{name}\"],\"State\":\"{}\",\"Labels\":{{\"dev.workerd.session\":\"{SESSION}\"}}}}",
                        if *running { "running" } else { "exited" }
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            format!("[{entries}]")
        };
        write_json(&mut stream, 200, &body).await;
        return;
    }
    if target.starts_with("/containers/") && target.contains("/stop?") {
        let object = target
            .trim_start_matches("/containers/")
            .split("/stop?")
            .next()
            .unwrap_or_default();
        let name = object.strip_prefix("id-").unwrap_or(object);
        let stopped = {
            let mut inner = state.inner.lock().unwrap();
            if let Some(running) = inner.containers.get_mut(name) {
                *running = false;
                inner.stop_calls.push(name.to_string());
                true
            } else {
                false
            }
        };
        write_empty(&mut stream, if stopped { 204 } else { 404 }).await;
        return;
    }
    write_empty(&mut stream, 404).await;
}

async fn write_json(stream: &mut UnixStream, status: u16, body: &str) {
    let response = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
}

async fn write_empty(stream: &mut UnixStream, status: u16) {
    let response =
        format!("HTTP/1.1 {status} OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(response.as_bytes()).await;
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

async fn wait_for_stop_count(state: &DockerState, count: usize) {
    for _ in 0..50 {
        if state.stop_calls().len() >= count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "timed out waiting for {count} stop calls; got {:?}",
        state.stop_calls()
    );
}

fn sign_activity(body: &[u8]) -> String {
    let secret = of_securefs::parse_service_secret(
        b"0123456789abcdef0123456789abcdef",
        of_securefs::SecretPurpose::ServiceHmac,
    )
    .unwrap();
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body);
    hex::encode(mac.finalize().into_bytes())
}

fn canonical_container() -> String {
    format!("workerd-{SESSION}-{UNIQUE}-{ACTOR}")
}

fn activity_body(container: &str) -> Vec<u8> {
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 10_000;
    format!(
        "{{\"schemaVersion\":1,\"tenantId\":\"tenant:test\",\"workerId\":\"w-test\",\"className\":\"Counter\",\"uniqueKey\":\"{UNIQUE}\",\"actorId\":\"{ACTOR}\",\"container\":\"{container}\",\"expiresAtUnixMs\":{expires}}}"
    )
    .into_bytes()
}

async fn report_activity(control_path: &Path, container: &str) -> io::Result<String> {
    let body = activity_body(container);
    let signature = sign_activity(&body);
    let request = format!(
        "POST /v1/activity HTTP/1.1\r\nHost: control\r\nContent-Length: {}\r\nX-Of-Activity-Sha256: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        signature,
        String::from_utf8_lossy(&body)
    );
    let mut stream = UnixStream::connect(control_path).await?;
    stream.write_all(request.as_bytes()).await?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await?;
    Ok(String::from_utf8_lossy(&response).to_string())
}

#[tokio::test]
async fn activity_refreshes_then_silence_stops_app_and_sidecar() {
    let harness = ReaperHarness::start(&[], 100).await;
    // Let the startup sweep finish while the session is empty; objects inserted
    // afterwards are new-generation containers rather than restart unknowns.
    tokio::time::sleep(Duration::from_millis(60)).await;
    let base = canonical_container();
    harness.state.insert_running(&base);
    harness.state.insert_running(&format!("{base}-proxy"));

    for _ in 0..4 {
        let response = report_activity(&harness.control_path, &base).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(
        harness.state.stop_calls().is_empty(),
        "active container was stopped: {:?}",
        harness.state.stop_calls()
    );

    wait_for_stop_count(&harness.state, 2).await;
    let calls = harness.state.stop_calls();
    assert!(calls.contains(&base));
    assert!(calls.contains(&format!("{base}-proxy")));
    harness.stop().await;
}

#[tokio::test]
async fn startup_fail_closed_stops_unknown_running_generation() {
    let harness = ReaperHarness::start(&["orphan", "orphan-proxy"], 60_000).await;

    wait_for_stop_count(&harness.state, 2).await;
    let calls = harness.state.stop_calls();
    assert!(calls.contains(&"orphan".to_string()));
    assert!(calls.contains(&"orphan-proxy".to_string()));

    let settled = harness.state.stop_calls().len();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        settled,
        harness.state.stop_calls().len(),
        "stopped startup generation must not be reaped repeatedly"
    );
    harness.stop().await;
}

fn write_lease(root: &Path, class: &str, holder: &str) {
    let dir = root.join("do").join(class);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("placement"),
        format!(
            "{{\"v\":1,\"epoch\":1,\"holder\":\"{holder}\",\"expires_at_ms\":{}}}",
            u64::MAX / 2
        ),
    )
    .unwrap();
}

#[tokio::test]
async fn placement_holder_migration_stops_container_pair() {
    let lease_dir = tempfile::tempdir().unwrap();
    let lease_root = lease_dir.path().join("objstore");
    write_lease(&lease_root, "class", "local");
    let harness = ReaperHarness::start_with_lease(
        &[],
        60_000,
        Some(LeaseWatchConfig {
            store: of_container_agent::LeaseStoreConfig::Fs {
                root: lease_root.clone(),
            },
            holder_id: "local".to_string(),
            holder_id_file: None,
            clock_skew_margin_ms: 100,
        }),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    let actor = "a".repeat(64);
    let base = format!("workerd-{SESSION}-class-{actor}");
    harness.state.insert_running(&base);
    harness.state.insert_running(&format!("{base}-proxy"));
    tokio::time::sleep(Duration::from_millis(70)).await;
    assert!(harness.state.stop_calls().is_empty());

    write_lease(&lease_root, "class", "remote");
    wait_for_stop_count(&harness.state, 2).await;
    let calls = harness.state.stop_calls();
    assert!(calls.contains(&base));
    assert!(calls.contains(&format!("{base}-proxy")));
    harness.stop().await;
}

#[tokio::test]
async fn control_api_rejects_proxy_identity_and_encoded_alias() {
    let harness = ReaperHarness::start(&[], 60_000).await;
    for name in [
        format!("{}-proxy", canonical_container()),
        canonical_container().replace(ACTOR, "encoded%2Fobject"),
    ] {
        let response = report_activity(&harness.control_path, &name).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    }
    harness.stop().await;
}
