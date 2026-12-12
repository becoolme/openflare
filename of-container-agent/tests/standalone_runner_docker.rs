//! Docker-backed standalone runner rollout test.
//!
//! Ignored by default because it requires a Docker daemon with both `runc`
//! and `runsc` registered. Run explicitly with:
//!
//! ```text
//! OF_CONTAINER_RUNNER_DOCKER_TESTS=1 \
//!   cargo test -p of-container-agent --test standalone_runner_docker -- --ignored
//! ```

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use of_container_agent::standalone::health::NetProber;
use of_container_agent::standalone::model::{
    Assignment, InstanceDesired, NetworkDesired, PortDesired, PortProtocol, RestartPolicy,
    StandaloneContainerDesired, TenantAssignment, VolumeMountDesired,
};
use of_container_agent::standalone::{docker, ipam, naming, Mode, RunnerConfig};
use of_container_agent::standalone::{NoFirewall, STATUS_FILE};
use of_container_agent::DockerControl;
use tempfile::TempDir;
use tokio::time::sleep;

const IMAGE: &str = "nginx@sha256:7fc0fb4af7bf006aeb31aea88069976060f8f0a0a86b667126742cc17f4e31ae";
struct Names {
    tenant: String,
    network: String,
    container: String,
    deployment: String,
    volume: String,
}

fn names() -> Names {
    let suffix = std::process::id().to_string();
    Names {
        tenant: format!("it{suffix}"),
        network: format!("env_it{suffix}"),
        container: format!("ctr_it{suffix}"),
        deployment: format!("dep_it{suffix}"),
        volume: format!("vol_it{suffix}"),
    }
}

fn enabled() -> bool {
    std::env::var("OF_CONTAINER_RUNNER_DOCKER_TESTS")
        .ok()
        .as_deref()
        == Some("1")
}

fn socket() -> PathBuf {
    std::env::var("OF_CONTAINER_RUNNER_DOCKER_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/var/run/docker.sock"))
}

fn docker_output(socket: &Path, args: &[&str]) -> Output {
    let mut command = Command::new("docker");
    if socket != Path::new("/var/run/docker.sock") {
        command
            .arg("-H")
            .arg(format!("unix://{}", socket.display()));
    }
    command.args(args);
    command.output().expect("failed to execute docker CLI")
}

fn docker_stdout(socket: &Path, args: &[&str]) -> Result<String, String> {
    let output = docker_output(socket, args);
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        Err(format!(
            "docker {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn docker_lines(socket: &Path, args: &[&str]) -> Vec<String> {
    docker_stdout(socket, args)
        .unwrap_or_default()
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

fn docker_runtimes(socket: &Path) -> Vec<String> {
    docker_lines(
        socket,
        &[
            "info",
            "--format",
            "{{range $name, $_ := .Runtimes}}{{println $name}}{{end}}",
        ],
    )
}

struct Cleanup {
    socket: PathBuf,
    network: String,
    volume: String,
    container: String,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        for id in docker_lines(
            &self.socket,
            &[
                "ps",
                "-aq",
                "--filter",
                &format!("label={}={}", naming::LABEL_CONTAINER, self.container),
            ],
        ) {
            let _ = docker_output(&self.socket, &["rm", "-f", &id]);
        }
        let _ = docker_output(&self.socket, &["volume", "rm", "-f", &self.volume]);
        let _ = docker_output(&self.socket, &["network", "rm", &self.network]);
    }
}

fn config(root: &TempDir, socket: PathBuf, runtime: &str) -> RunnerConfig {
    RunnerConfig {
        standalone_dir: root.path().join("standalone"),
        render_inputs_dir: root.path().join("inputs"),
        runtime_dir: root.path().join("runtime"),
        docker_socket: socket,
        socket_gid: None,
        mode: Mode::SingleOwner,
        runtime: runtime.into(),
        subnet_pool: ipam::Pool::parse(&format!("10.{}.0.0/16", 180 + (std::process::id() % 60)))
            .unwrap(),
        enforce_disk_quota: false,
        reconcile_interval: Duration::from_secs(1),
        pull_timeout: Duration::from_secs(300),
        stop_grace: Duration::from_secs(2),
        volume_stop_grace: Duration::from_secs(2),
        host_rollout_concurrency: 1,
        manage_firewall: false,
        dns: vec![],
        gateway_map_dir: None,
        public_tcp_dir: None,
        public_tcp_status_file: None,
        default_start_grace: Duration::from_secs(1),
    }
}

fn assignment(names: &Names) -> Assignment {
    Assignment {
        revision: 1,
        envelope_digest: "b".repeat(64),
        tenants: vec![TenantAssignment {
            tenant_id: names.tenant.clone(),
            networks: vec![NetworkDesired {
                network_id: names.network.clone(),
                egress: of_container_agent::standalone::model::Egress::Internet,
            }],
            standalone_containers: vec![StandaloneContainerDesired {
                container_id: names.container.clone(),
                name: "marker".into(),
                network_id: names.network.clone(),
                deployment_id: names.deployment.clone(),
                image: IMAGE.into(),
                image_credential_ref: None,
                command: Some(vec!["/bin/sh".into()]),
                args: Some(vec![
                    "-c".into(),
                    "trap 'exit 0' TERM INT; if [ ! -f /data/marker ]; then head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \\n' > /data/marker; fi; while true; do sleep 3600 & wait $!; done".into(),
                ]),
                env: vec![],
                ports: vec![PortDesired {
                    name: "http".into(),
                    container_port: 8080,
                    protocol: PortProtocol::Http,
                }],
                routes: vec![],
                public_tcp: vec![],
                instance: InstanceDesired {
                    vcpu_micros: 62_500,
                    memory_mib: 256,
                    disk_mb: 2_000,
                },
                replicas: 1,
                health_check: None,
                volumes: vec![VolumeMountDesired {
                    volume_id: names.volume.clone(),
                    mount_path: "/data".into(),
                    read_only: false,
                }],
                restart_policy: RestartPolicy::Always,
                readonly_rootfs: false,
                stopped: false,
            }],
        }],
        container_deletions: vec![],
    }
}

fn write_assignment(config: &RunnerConfig, names: &Names) {
    let bytes = serde_json::to_vec_pretty(&assignment(names)).unwrap();
    std::fs::write(config.standalone_dir.join("assignment.json"), bytes).unwrap();
}

fn live_instances(socket: &Path, names: &Names) -> Vec<String> {
    docker_lines(
        socket,
        &[
            "ps",
            "--filter",
            &format!("label={}={}", naming::LABEL_CONTAINER, names.container),
            "--format",
            "{{.Names}}",
        ],
    )
}

fn marker(socket: &Path, names: &Names) -> Option<String> {
    for name in live_instances(socket, names) {
        if let Ok(value) = docker_stdout(socket, &["exec", &name, "cat", "/data/marker"]) {
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

fn rollout_finished(config: &RunnerConfig) -> bool {
    let Ok(bytes) = std::fs::read(config.standalone_dir.join(STATUS_FILE)) else {
        return false;
    };
    let Ok(status) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };
    status.get("hostRollout").is_none()
}

#[tokio::test]
#[ignore = "requires Docker plus both runc and runsc"]
async fn runtime_rollout_preserves_volume_marker() {
    if !enabled() {
        eprintln!("skipping: set OF_CONTAINER_RUNNER_DOCKER_TESTS=1");
        return;
    }
    let socket = socket();
    if !socket.exists() {
        eprintln!(
            "skipping: Docker socket {} does not exist",
            socket.display()
        );
        return;
    }
    if !docker_output(&socket, &["version", "--format", "{{.Server.Version}}"])
        .status
        .success()
    {
        eprintln!("skipping: Docker daemon is not reachable");
        return;
    }
    let names = names();
    let runtimes = docker_runtimes(&socket);
    if !runtimes.iter().any(|runtime| runtime == "runc")
        || !runtimes.iter().any(|runtime| runtime == "runsc")
    {
        eprintln!("skipping: Docker runtimes must include both runc and runsc: {runtimes:?}");
        return;
    }

    let root = tempfile::tempdir().unwrap();
    let initial = config(&root, socket.clone(), "runc");
    for dir in [
        &initial.standalone_dir,
        &initial.render_inputs_dir,
        &initial.runtime_dir,
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }
    // The image may already be in the shared local store from an earlier run;
    // record the anonymous preparation this test would otherwise establish, so
    // the authority check does not depend on whether Docker had to pull.
    let authority = serde_json::json!({
        "version": 1,
        "prepared": { (IMAGE): [null] },
    });
    std::fs::write(
        initial.standalone_dir.join("image-authority.json"),
        serde_json::to_vec(&authority).unwrap(),
    )
    .unwrap();
    write_assignment(&initial, &names);
    let cleanup = Cleanup {
        socket: socket.clone(),
        network: naming::bridge_name(&names.network),
        volume: naming::volume_name(&names.tenant, &names.volume),
        container: names.container.clone(),
    };

    let control = DockerControl::new(socket.clone(), Duration::from_secs(5));
    let docker = docker::RealDocker::new(control, Duration::from_secs(300));
    let mut runner = of_container_agent::standalone::reconcile::Runner::new(
        initial.clone(),
        docker,
        NoFirewall,
        NetProber,
    )
    .unwrap();
    runner.tick(std::time::Instant::now()).await;

    let mut original_marker = None;
    for _ in 0..30 {
        if let Some(value) = marker(&socket, &names) {
            original_marker = Some(value);
            break;
        }
        sleep(Duration::from_millis(250)).await;
    }
    let original_marker = original_marker.expect("initial container never wrote the volume marker");
    sleep(Duration::from_secs(2)).await;
    runner.tick(std::time::Instant::now()).await;
    drop(runner);

    // Simulate the operator restart that applies the new runtime. Persistent
    // runner state (IPAM, recorded host settings and containers) is reloaded;
    // the runner process object itself is intentionally not reused.
    let flipped = config(&root, socket.clone(), "runsc");
    write_assignment(&flipped, &names);
    let control = DockerControl::new(socket.clone(), Duration::from_secs(5));
    let docker = docker::RealDocker::new(control, Duration::from_secs(300));
    let mut runner = of_container_agent::standalone::reconcile::Runner::new(
        flipped.clone(),
        docker,
        NoFirewall,
        NetProber,
    )
    .unwrap();

    let mut converged = false;
    for _ in 0..60 {
        runner.tick(std::time::Instant::now()).await;
        let running = live_instances(&socket, &names);
        if rollout_finished(&flipped) && running.len() == 1 {
            let runtime = docker_stdout(
                &socket,
                &[
                    "inspect",
                    &running[0],
                    "--format",
                    "{{.HostConfig.Runtime}}",
                ],
            )
            .unwrap_or_default();
            if runtime == "runsc" {
                converged = true;
                break;
            }
        }
        sleep(Duration::from_millis(500)).await;
    }
    assert!(converged, "runsc rollout did not converge");
    assert_eq!(
        marker(&socket, &names).as_deref(),
        Some(original_marker.as_str()),
        "volume marker changed across the runtime migration"
    );
    drop(runner);
    drop(cleanup);
}

fn started_at(socket: &Path, name: &str) -> String {
    docker_stdout(
        socket,
        &["inspect", name, "--format", "{{.State.StartedAt}}"],
    )
    .unwrap_or_default()
}

/// The issue-803 regression: a database-style container still in its slow
/// first boot must survive a public TCP exposure touching down. Before the
/// fix the exposure changed the replacement fingerprint, so the runner
/// stopped the half-initialized container and started over.
#[tokio::test]
#[ignore = "requires Docker"]
async fn exposing_public_tcp_mid_first_boot_keeps_the_instance() {
    use of_container_agent::standalone::model::PublicTcpDesired;
    use of_container_agent::standalone::public_tcp::PUBLIC_TCP_MAP_FILE;

    if !enabled() {
        eprintln!("skipping: set OF_CONTAINER_RUNNER_DOCKER_TESTS=1");
        return;
    }
    let socket = socket();
    if !socket.exists()
        || !docker_output(&socket, &["version", "--format", "{{.Server.Version}}"])
            .status
            .success()
    {
        eprintln!("skipping: Docker daemon is not reachable");
        return;
    }
    if !docker_runtimes(&socket)
        .iter()
        .any(|runtime| runtime == "runc")
    {
        eprintln!("skipping: Docker runtimes must include runc");
        return;
    }

    let names = names();
    let root = tempfile::tempdir().unwrap();
    let mut config = config(&root, socket.clone(), "runc");
    let map_dir = root.path().join("public-tcp");
    std::fs::create_dir_all(&map_dir).unwrap();
    config.public_tcp_dir = Some(map_dir.clone());
    for dir in [
        &config.standalone_dir,
        &config.render_inputs_dir,
        &config.runtime_dir,
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let authority = serde_json::json!({
        "version": 1,
        "prepared": { (IMAGE): [null] },
    });
    std::fs::write(
        config.standalone_dir.join("image-authority.json"),
        serde_json::to_vec(&authority).unwrap(),
    )
    .unwrap();

    // Slow first boot against a persistent volume: twenty seconds of
    // "initialization", a boot counter, and a shutdown marker that only a
    // SIGTERM would write. Any recreate leaves evidence behind.
    let mut desired = assignment(&names);
    let spec = &mut desired.tenants[0].standalone_containers[0];
    spec.args = Some(vec![
        "-c".into(),
        "trap 'echo term > /data/shutdown; exit 0' TERM INT; echo boot >> /data/boots; sleep 20; echo ready > /data/ready; while true; do sleep 3600 & wait $!; done".into(),
    ]);
    spec.ports.push(PortDesired {
        name: "db".into(),
        container_port: 5432,
        protocol: PortProtocol::Tcp,
    });
    let write = |desired: &Assignment| {
        std::fs::write(
            config.standalone_dir.join("assignment.json"),
            serde_json::to_vec_pretty(desired).unwrap(),
        )
        .unwrap();
    };
    write(&desired);
    let cleanup = Cleanup {
        socket: socket.clone(),
        network: naming::bridge_name(&names.network),
        volume: naming::volume_name(&names.tenant, &names.volume),
        container: names.container.clone(),
    };

    let control = DockerControl::new(socket.clone(), Duration::from_secs(5));
    let docker = docker::RealDocker::new(control, Duration::from_secs(300));
    let mut runner = of_container_agent::standalone::reconcile::Runner::new(
        config.clone(),
        docker,
        NoFirewall,
        NetProber,
    )
    .unwrap();
    // Image pulls can take minutes on a cold daemon.
    let mut up = Vec::new();
    for _ in 0..240 {
        runner.tick(std::time::Instant::now()).await;
        up = live_instances(&socket, &names);
        if !up.is_empty() {
            break;
        }
        sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(up.len(), 1, "first-boot instance never came up");
    let instance = up[0].clone();
    let started = started_at(&socket, &instance);
    assert!(!started.is_empty(), "instance inspect failed");

    // Expose the TCP port while the entrypoint is still in its twenty-second
    // first boot.
    desired.tenants[0].standalone_containers[0].public_tcp = vec![PublicTcpDesired {
        port_name: "db".into(),
        host_port: 29_000 + (std::process::id() % 1000) as u16,
        allow_cidrs: vec!["0.0.0.0/0".into()],
    }];
    write(&desired);
    runner.tick(std::time::Instant::now()).await;
    assert_eq!(
        live_instances(&socket, &names),
        vec![instance.clone()],
        "exposing a port recreated the container"
    );
    assert_eq!(
        started_at(&socket, &instance),
        started,
        "the container restarted when the port was exposed"
    );
    let bytes = std::fs::read(map_dir.join(PUBLIC_TCP_MAP_FILE)).unwrap();
    assert_eq!(
        of_container_gateway::public_tcp::PublicTcpMap::parse(&bytes)
            .unwrap()
            .entries
            .len(),
        1,
        "the ingress map gained the exposure in place"
    );

    // The first boot finishes undisturbed: exactly one boot, no SIGTERM.
    let mut ready = false;
    for _ in 0..80 {
        runner.tick(std::time::Instant::now()).await;
        let value =
            docker_stdout(&socket, &["exec", &instance, "cat", "/data/ready"]).unwrap_or_default();
        if value == "ready" {
            ready = true;
            break;
        }
        sleep(Duration::from_millis(500)).await;
    }
    assert!(ready, "first boot never completed");
    let boots =
        docker_stdout(&socket, &["exec", &instance, "cat", "/data/boots"]).unwrap_or_default();
    assert_eq!(
        boots.lines().count(),
        1,
        "entrypoint ran more than once: {boots:?}"
    );
    let shutdown = docker_output(&socket, &["exec", &instance, "cat", "/data/shutdown"]);
    assert!(
        !shutdown.status.success(),
        "shutdown marker exists: the first-boot container was signalled"
    );

    // Unexposing again keeps the same instance, too.
    desired.tenants[0].standalone_containers[0]
        .public_tcp
        .clear();
    write(&desired);
    runner.tick(std::time::Instant::now()).await;
    assert_eq!(live_instances(&socket, &names), vec![instance.clone()]);
    assert_eq!(started_at(&socket, &instance), started);
    let bytes = std::fs::read(map_dir.join(PUBLIC_TCP_MAP_FILE)).unwrap();
    assert!(
        of_container_gateway::public_tcp::PublicTcpMap::parse(&bytes)
            .unwrap()
            .entries
            .is_empty()
    );

    drop(runner);
    drop(cleanup);
}
