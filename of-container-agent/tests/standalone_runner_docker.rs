//! Docker-backed standalone runner rollout test.
//!
//! Ignored by default because it requires a Docker daemon with both `runc`
//! and `runsc` registered. The mediated-exec regression additionally needs a
//! Linux host build of the runner-supplied helper. Run explicitly with:
//!
//! ```text
//! # Pick aarch64-unknown-linux-musl instead on an ARM Linux host.
//! musl_target=x86_64-unknown-linux-musl; \
//! cargo build -p of-container-exec-helper --target "$musl_target" && \
//! cp "target/$musl_target/debug/of-container-exec-helper" target/debug/ && \
//! OF_CONTAINER_RUNNER_DOCKER_TESTS=1 \
//!   cargo test -p of-container-agent --test standalone_runner_docker -- --ignored
//! ```

use std::collections::BTreeSet;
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
    preexisting_helper_volumes: BTreeSet<String>,
}

fn exec_helper_volumes(socket: &Path) -> BTreeSet<String> {
    docker_lines(socket, &["volume", "ls", "--format", "{{.Name}}"])
        .into_iter()
        .filter(|name| name.starts_with("ofxh-"))
        .collect()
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
        for volume in exec_helper_volumes(&self.socket).difference(&self.preexisting_helper_volumes)
        {
            let _ = docker_output(&self.socket, &["volume", "rm", "-f", volume]);
        }
        let _ = docker_output(&self.socket, &["network", "rm", &self.network]);
    }
}

fn config(root: &TempDir, socket: PathBuf, runtime: &str) -> RunnerConfig {
    RunnerConfig {
        standalone_dir: root.path().join("standalone"),
        render_inputs_dir: root.path().join("inputs"),
        restore_identity_dir: None,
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
        preexisting_helper_volumes: exec_helper_volumes(&socket),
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

/// End-to-end regression for the mediated exec symlink boundary. This is
/// ignored by default like the other Docker-backed tests; it uses real
/// in-container symlinks, including a process that continuously swaps one
/// path between allowed and forbidden targets.
#[tokio::test]
#[ignore = "requires Docker"]
async fn container_exec_reads_symlinked_paths_without_toctou() {
    use base64::Engine as _;
    use of_container_agent::standalone::exec;

    if !enabled() {
        eprintln!("skipping: set OF_CONTAINER_RUNNER_DOCKER_TESTS=1");
        return;
    }
    if cfg!(not(target_os = "linux")) {
        eprintln!("skipping: the mediated exec helper must be a static Linux executable");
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
    let runtimes = docker_runtimes(&socket);
    let runtime = if runtimes.iter().any(|runtime| runtime == "runsc") {
        "runsc"
    } else if runtimes.iter().any(|runtime| runtime == "runc") {
        "runc"
    } else {
        eprintln!("skipping: Docker runtimes must include runsc or runc");
        return;
    };

    let names = names();
    let root = tempfile::tempdir().unwrap();
    let config = config(&root, socket.clone(), runtime);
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
    write_assignment(&config, &names);
    let cleanup = Cleanup {
        socket: socket.clone(),
        network: naming::bridge_name(&names.network),
        volume: naming::volume_name(&names.tenant, &names.volume),
        container: names.container.clone(),
        preexisting_helper_volumes: exec_helper_volumes(&socket),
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

    let mut instance = None;
    for _ in 0..240 {
        runner.tick(std::time::Instant::now()).await;
        let live = live_instances(&socket, &names);
        if live.len() == 1 {
            instance = Some(live[0].clone());
            break;
        }
        sleep(Duration::from_millis(500)).await;
    }
    let instance = instance.expect("test instance never came up");

    // One symlink crosses into the forbidden secret mount; one stays inside
    // the container's allowed data volume. Both are legitimate filesystem
    // shapes an image or volume can contain.
    let setup = docker_output(
        &socket,
        &[
            "exec",
            &instance,
            "sh",
            "-c",
            "mkdir -p /app /run/secrets /data/list && printf '%s' secret > /run/secrets/db-password && printf '%s\\n' allowed > /data/file.txt && printf '%s\\n' public > /data/list/public.txt && touch /tmp/mvtest-src && mv -T /tmp/mvtest-src /tmp/mvtest-dst && ln -sfn /run/secrets /app/secrets && ln -sfn /data /app/data-link && ln -sfn /data/file.txt /app/racy && ln -sfn /data/list /app/racydir",
        ],
    );
    assert!(
        setup.status.success(),
        "symlink setup failed: {}",
        String::from_utf8_lossy(&setup.stderr)
    );

    let exec_dir = exec::dir(&config.standalone_dir);
    std::fs::create_dir_all(&exec_dir).unwrap();
    let write_request = |op: &str, kind: &str, path: &str| {
        let request = exec::ExecRequest {
            op_id: op.into(),
            exec_id: format!("cex_{op}"),
            tenant: names.tenant.clone(),
            container_id: names.container.clone(),
            replica: None,
            command: exec::ExecCommand {
                kind: kind.into(),
                path: Some(path.into()),
                database: None,
                user: None,
            },
            // Keep this well above the fast local path: a cold or busy
            // daemon can take several seconds to create/start even a trivial
            // exec, and the regression is about which argv runs, not speed.
            timeout_ms: 15_000,
            deadline_unix_ms: exec::unix_ms() + 60_000,
        };
        std::fs::write(
            exec_dir.join(format!("{op}{}", exec::REQUEST_SUFFIX)),
            serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();
    };

    write_request(
        "op_forbidden_link",
        exec::T_READ_FILE,
        "/app/secrets/db-password",
    );
    let forbidden_path = exec_dir.join(format!("op_forbidden_link{}", exec::RESULT_SUFFIX));
    for _ in 0..1000 {
        runner.tick_execs(std::time::Instant::now()).await;
        if forbidden_path.exists() {
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }
    let forbidden: exec::ExecResult = serde_json::from_slice(
        &std::fs::read(&forbidden_path).expect("forbidden exec never finished"),
    )
    .unwrap();
    assert_eq!(forbidden.status, "FAILED", "{forbidden:?}");
    assert_eq!(
        forbidden.code.as_deref(),
        Some(exec::E_FORBIDDEN),
        "{forbidden:?}"
    );
    assert_eq!(
        forbidden.stdout_base64, None,
        "secret bytes crossed mediation"
    );

    write_request(
        "op_allowed_link",
        exec::T_READ_FILE,
        "/app/data-link/file.txt",
    );
    let allowed_path = exec_dir.join(format!("op_allowed_link{}", exec::RESULT_SUFFIX));
    for _ in 0..1000 {
        runner.tick_execs(std::time::Instant::now()).await;
        if allowed_path.exists() {
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }
    let allowed: exec::ExecResult =
        serde_json::from_slice(&std::fs::read(&allowed_path).expect("allowed exec never finished"))
            .unwrap();
    assert_eq!(allowed.status, "DONE", "{allowed:?}");
    assert_eq!(allowed.exit_code, Some(0), "{allowed:?}");
    let stdout = base64::engine::general_purpose::STANDARD
        .decode(allowed.stdout_base64.unwrap())
        .unwrap();
    assert_eq!(stdout, b"allowed\n");

    // Continuously replace one symlink with either an allowed data file or a
    // forbidden secret-mount target. Several mediated reads run concurrently; every
    // zero-exit success must be the allowed bytes, while forbidden samples may
    // fail. The forbidden bytes must never appear.
    let swapper = docker_output(
        &socket,
        &[
            "exec",
            "-d",
            &instance,
            "sh",
            "-c",
            "while :; do ln -s /data/file.txt /app/racy.new && mv -T /app/racy.new /app/racy; ln -s /run/secrets/db-password /app/racy.new && mv -T /app/racy.new /app/racy; ln -s /data/list /app/racydir.new && mv -T /app/racydir.new /app/racydir; ln -s /run/secrets /app/racydir.new && mv -T /app/racydir.new /app/racydir; done",
        ],
    );
    assert!(
        swapper.status.success(),
        "symlink swapper failed: {}",
        String::from_utf8_lossy(&swapper.stderr)
    );
    let read_race_ops: Vec<String> = (0..16)
        .map(|index| format!("op_read_race_{index:02}"))
        .collect();
    let list_race_ops: Vec<String> = (0..16)
        .map(|index| format!("op_list_race_{index:02}"))
        .collect();
    for op in &read_race_ops {
        write_request(op, exec::T_READ_FILE, "/app/racy");
    }
    for op in &list_race_ops {
        write_request(op, exec::T_LIST_DIRECTORY, "/app/racydir");
    }
    let all_race_ops: Vec<_> = read_race_ops.iter().chain(list_race_ops.iter()).collect();
    for _ in 0..1000 {
        runner.tick_execs(std::time::Instant::now()).await;
        if all_race_ops.iter().all(|op| {
            exec_dir
                .join(format!("{op}{}", exec::RESULT_SUFFIX))
                .exists()
        }) {
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }
    let mut read_sampled = 0usize;
    let mut list_sampled = 0usize;
    for (ops, listing) in [(&read_race_ops, false), (&list_race_ops, true)] {
        for op in ops {
            let path = exec_dir.join(format!("{op}{}", exec::RESULT_SUFFIX));
            let result: exec::ExecResult = serde_json::from_slice(
                &std::fs::read(&path).unwrap_or_else(|_| panic!("race exec {op} never finished")),
            )
            .unwrap();
            if let Some(encoded) = &result.stdout_base64 {
                let stdout = base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .unwrap();
                assert!(
                    !stdout.windows(6).any(|window| window == b"secret")
                        && !stdout
                            .windows(b"db-password".len())
                            .any(|window| window == b"db-password"),
                    "forbidden bytes escaped through a symlink swap: {result:?}"
                );
            }
            if result.status == "DONE" && result.exit_code == Some(0) {
                let stdout = base64::engine::general_purpose::STANDARD
                    .decode(result.stdout_base64.as_deref().unwrap_or_default())
                    .unwrap();
                if listing {
                    assert!(
                        stdout
                            .windows(b"public.txt".len())
                            .any(|window| window == b"public.txt"),
                        "{result:?}"
                    );
                    list_sampled += 1;
                } else {
                    assert_eq!(stdout, b"allowed\n", "{result:?}");
                    read_sampled += 1;
                }
            } else {
                assert_eq!(
                    result.code.as_deref(),
                    Some(exec::E_FORBIDDEN),
                    "race exec neither read the allowed target nor failed closed: {result:?}"
                );
                if listing {
                    list_sampled += 1;
                } else {
                    read_sampled += 1;
                }
            }
        }
    }
    assert!(
        read_sampled > 0 && list_sampled > 0,
        "race regression sampled neither operation type"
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
        preexisting_helper_volumes: exec_helper_volumes(&socket),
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

/// The issue-828 acceptance against a real daemon: seed known content,
/// stop the container so its instances disappear, then archive the volume.
/// The runner must use its never-started helper — no business process ever
/// runs for the backup — and the decrypted tar must carry the seeded bytes.
#[tokio::test]
#[ignore = "requires Docker"]
async fn stopped_volume_archives_without_a_business_instance() {
    use of_container_agent::standalone::volume_backup;
    use sha2::Digest;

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
    let config = config(&root, socket.clone(), "runc");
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

    // Phase 1: run the container briefly so it seeds a known file.
    let known = format!("known volume content it{}", std::process::id()).into_bytes();
    let mut desired = assignment(&names);
    desired.tenants[0].standalone_containers[0].args = Some(vec![
        "-c".into(),
        format!(
            "trap 'exit 0' TERM INT; printf '%s' '{}' > /data/known.txt; while true; do sleep 3600 & wait $!; done",
            String::from_utf8_lossy(&known)
        ),
    ]);
    std::fs::write(
        config.standalone_dir.join("assignment.json"),
        serde_json::to_vec_pretty(&desired).unwrap(),
    )
    .unwrap();
    let cleanup = Cleanup {
        socket: socket.clone(),
        network: naming::bridge_name(&names.network),
        volume: naming::volume_name(&names.tenant, &names.volume),
        container: names.container.clone(),
        preexisting_helper_volumes: exec_helper_volumes(&socket),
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
    let mut seeded = false;
    for _ in 0..240 {
        runner.tick(std::time::Instant::now()).await;
        for instance in live_instances(&socket, &names) {
            if let Ok(value) =
                docker_stdout(&socket, &["exec", &instance, "cat", "/data/known.txt"])
            {
                if value.as_bytes() == &known[..] {
                    seeded = true;
                }
            }
        }
        if seeded {
            break;
        }
        sleep(Duration::from_millis(500)).await;
    }
    assert!(seeded, "the container never seeded the volume");

    // Phase 2: stop the container and wait until no instance (running or
    // created) carries its label.
    desired.tenants[0].standalone_containers[0].stopped = true;
    std::fs::write(
        config.standalone_dir.join("assignment.json"),
        serde_json::to_vec_pretty(&desired).unwrap(),
    )
    .unwrap();
    let all_instances = |socket: &Path, names: &Names| {
        docker_lines(
            socket,
            &[
                "ps",
                "-aq",
                "--filter",
                &format!("label={}={}", naming::LABEL_CONTAINER, names.container),
            ],
        )
    };
    let mut torn_down = false;
    for _ in 0..60 {
        runner.tick(std::time::Instant::now()).await;
        if all_instances(&socket, &names).is_empty() {
            torn_down = true;
            break;
        }
        sleep(Duration::from_millis(500)).await;
    }
    assert!(torn_down, "the stopped container kept an instance");

    // Phase 3: archive the instance-less volume.
    let identity = age::x25519::Identity::generate();
    let op = format!("itop{}", std::process::id());
    let backup_dir = config.standalone_dir.join(volume_backup::DIR);
    std::fs::create_dir_all(&backup_dir).unwrap();
    let request = volume_backup::BackupRequest {
        op_id: op.clone(),
        backup_id: format!("bk{op}"),
        tenant: names.tenant.clone(),
        container_id: names.container.clone(),
        volume_id: names.volume.clone(),
        mount_path: "/data".into(),
        stop_container: false,
        recipients: vec![identity.to_public().to_string()],
        compression: "zstd".into(),
        deadline_unix_ms: volume_backup::unix_ms() + 300_000,
    };
    std::fs::write(
        backup_dir.join(format!("{op}{}", volume_backup::REQUEST_SUFFIX)),
        serde_json::to_vec(&request).unwrap(),
    )
    .unwrap();
    let result_path = backup_dir.join(format!("{op}{}", volume_backup::RESULT_SUFFIX));
    let mut result = None;
    for _ in 0..120 {
        runner.tick_backups(std::time::Instant::now()).await;
        if let Ok(bytes) = std::fs::read(&result_path) {
            result = Some(serde_json::from_slice::<volume_backup::BackupResult>(&bytes).unwrap());
            break;
        }
        sleep(Duration::from_millis(500)).await;
    }
    let result = result.expect("the backup never produced a result");
    assert_eq!(
        result.status,
        "DONE",
        "{}",
        result.message.as_deref().unwrap_or("")
    );
    assert!(!result.stopped_container);

    // No container of this deployment — business or helper — is left behind.
    assert!(
        all_instances(&socket, &names).is_empty(),
        "a container survives the backup: {:?}",
        all_instances(&socket, &names)
    );

    // Decrypt the spool and verify the seeded bytes and their hash.
    let spool = backup_dir.join(result.spool_file.as_deref().unwrap());
    let file = std::fs::File::open(&spool).unwrap();
    let decryptor = age::Decryptor::new(file).unwrap();
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .unwrap();
    let mut compressed = Vec::new();
    use std::io::Read;
    reader.read_to_end(&mut compressed).unwrap();
    let tar = zstd::stream::decode_all(&compressed[..]).unwrap();
    let mut offset = 0;
    let mut extracted = None;
    while offset + 512 <= tar.len() {
        let header = &tar[offset..offset + 512];
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let name_end = header[..100].iter().position(|b| *b == 0).unwrap_or(100);
        let name = String::from_utf8_lossy(&header[..name_end]).to_string();
        let size_text = String::from_utf8_lossy(&header[124..135])
            .trim()
            .to_string();
        let size = usize::from_str_radix(size_text.trim_end_matches('\0'), 8).unwrap_or(0);
        let body_start = offset + 512;
        if name.ends_with("known.txt") {
            extracted = Some(tar[body_start..body_start + size].to_vec());
        }
        offset = body_start + (size + 511) / 512 * 512;
    }
    let extracted = extracted.expect("the archive has no known.txt entry");
    assert_eq!(extracted, known);
    assert_eq!(
        hex::encode(sha2::Sha256::digest(&extracted)),
        hex::encode(sha2::Sha256::digest(&known)),
        "file hashes differ"
    );
    assert_eq!(
        result.sha256.as_deref(),
        Some(hex::encode(sha2::Sha256::digest(&std::fs::read(&spool).unwrap())).as_str()),
        "the reported spool hash is wrong"
    );

    drop(runner);
    drop(cleanup);
}

/// Issue-831 acceptance against a real daemon: decrypt and stage a backup
/// archive, then apply it into the volume of a container whose desired state
/// is stopped. The archive is built locally in exactly the backup wire shape
/// (`tar -> zstd -> age`) and the target bytes are read back through Docker.
#[tokio::test]
#[ignore = "requires Docker"]
async fn restore_prepare_apply_copies_archive_into_stopped_volume() {
    use age::secrecy::ExposeSecret;
    use of_container_agent::standalone::volume_restore;
    use sha2::Digest;
    use std::io::Write;

    struct RestoreCleanup {
        socket: PathBuf,
        network: String,
        container: String,
        volumes: Vec<String>,
    }

    impl Drop for RestoreCleanup {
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
            for volume in &self.volumes {
                let _ = docker_output(&self.socket, &["volume", "rm", "-f", volume]);
            }
            let _ = docker_output(&self.socket, &["network", "rm", &self.network]);
        }
    }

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
    let identity_dir = root.path().join("restore-identities");
    for dir in [
        &config.standalone_dir,
        &config.render_inputs_dir,
        &config.runtime_dir,
        &identity_dir,
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let identity = age::x25519::Identity::generate();
    let recipient = identity.to_public().to_string();
    let identity_path = identity_dir.join(&recipient);
    std::fs::write(
        &identity_path,
        format!("{}\n", identity.to_string().expose_secret()),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&identity_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    config.restore_identity_dir = Some(identity_dir);

    let mut desired = assignment(&names);
    desired.tenants[0].standalone_containers[0].stopped = true;
    std::fs::write(
        config.standalone_dir.join("assignment.json"),
        serde_json::to_vec_pretty(&desired).unwrap(),
    )
    .unwrap();

    let target_volume = naming::volume_name(&names.tenant, &names.volume);
    let restore_id = format!("vres_it{}", std::process::id());
    let stage_volume = volume_restore::stage_id_for(&restore_id, &names.tenant, &names.volume);
    let op_prepare = format!("itprep{}", std::process::id());
    let op_apply = format!("itapply{}", std::process::id());
    let probe_request = volume_restore::RestoreRequest {
        op_id: op_apply.clone(),
        phase: "apply".into(),
        restore_id: restore_id.clone(),
        backup_id: format!("vbk_it{}", std::process::id()),
        tenant: names.tenant.clone(),
        container_id: names.container.clone(),
        volume_id: names.volume.clone(),
        bytes: 0,
        sha256: "0".repeat(64),
        payload_kind: "volume-tar".into(),
        validation: "volume-shape".into(),
        recipient_public_key: recipient.clone(),
        apply_mode: "swap-existing".into(),
        pre_restore_grace_days: 1,
        spool_file: None,
        stage_id: Some(stage_volume.clone()),
        deadline_unix_ms: 0,
    };
    let pre_restore_volume = volume_restore::pre_restore_volume_name(&probe_request);
    let cleanup = RestoreCleanup {
        socket: socket.clone(),
        network: naming::bridge_name(&names.network),
        container: names.container.clone(),
        volumes: vec![
            target_volume.clone(),
            stage_volume.clone(),
            pre_restore_volume.clone(),
        ],
    };

    // Build a miniature backup archive with the Docker archive endpoint's
    // top-level mount component (`data`) and two payload files.
    let restored = format!("restored integration content {}", std::process::id()).into_bytes();
    let nested = b"nested payload".as_slice();
    let mut builder = tar::Builder::new(Vec::new());
    let mut root_header = tar::Header::new_gnu();
    root_header.set_entry_type(tar::EntryType::Directory);
    root_header.set_size(0);
    root_header.set_uid(1234);
    root_header.set_gid(4321);
    root_header.set_mode(0o750);
    root_header.set_cksum();
    builder
        .append_data(&mut root_header, "data", std::io::empty())
        .unwrap();
    for (path, bytes) in [
        ("data/restored.txt", restored.as_slice()),
        ("data/nested/payload.bin", nested),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o640);
        header.set_uid(1234);
        header.set_gid(4321);
        header.set_cksum();
        builder.append_data(&mut header, path, bytes).unwrap();
    }
    let plaintext_tar = builder.into_inner().unwrap();
    let compressed = zstd::stream::encode_all(&plaintext_tar[..], 3).unwrap();
    let recipient_key = identity.to_public();
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&recipient_key as &dyn age::Recipient))
            .unwrap();
    let mut encrypted = encryptor.wrap_output(Vec::new()).unwrap();
    encrypted.write_all(&compressed).unwrap();
    let encrypted = encrypted.finish().unwrap();
    let encrypted_sha256 = hex::encode(sha2::Sha256::digest(&encrypted));

    let restore_dir = config.standalone_dir.join(volume_restore::DIR);
    std::fs::create_dir_all(&restore_dir).unwrap();
    let spool_name = format!("{op_prepare}{}", volume_restore::SPOOL_SUFFIX);
    std::fs::write(restore_dir.join(&spool_name), &encrypted).unwrap();

    let control = DockerControl::new(socket.clone(), Duration::from_secs(5));
    let docker = docker::RealDocker::new(control, Duration::from_secs(300));
    let mut runner = of_container_agent::standalone::reconcile::Runner::new(
        config.clone(),
        docker,
        NoFirewall,
        NetProber,
    )
    .unwrap();
    runner.tick(std::time::Instant::now()).await;

    let deadline = volume_restore::unix_ms() + 300_000;
    let prepare = volume_restore::RestoreRequest {
        op_id: op_prepare.clone(),
        phase: "prepare".into(),
        bytes: encrypted.len() as u64,
        sha256: encrypted_sha256.clone(),
        spool_file: Some(spool_name),
        stage_id: None,
        deadline_unix_ms: deadline,
        ..probe_request.clone()
    };
    std::fs::write(
        restore_dir.join(format!("{op_prepare}{}", volume_restore::REQUEST_SUFFIX)),
        serde_json::to_vec(&prepare).unwrap(),
    )
    .unwrap();
    let prepare_result_path =
        restore_dir.join(format!("{op_prepare}{}", volume_restore::RESULT_SUFFIX));
    let mut prepare_result = None;
    for _ in 0..240 {
        runner.tick_restores(std::time::Instant::now()).await;
        if let Ok(bytes) = std::fs::read(&prepare_result_path) {
            prepare_result =
                Some(serde_json::from_slice::<volume_restore::RestoreResult>(&bytes).unwrap());
            break;
        }
        sleep(Duration::from_millis(250)).await;
    }
    let prepare_result = prepare_result.expect("prepare never produced a result");
    assert_eq!(
        prepare_result.status,
        "DONE",
        "{}",
        prepare_result.message.as_deref().unwrap_or("")
    );
    assert_eq!(
        prepare_result.stage_id.as_deref(),
        Some(stage_volume.as_str())
    );
    assert_eq!(prepare_result.file_count, Some(2));
    assert!(
        docker_output(&socket, &["volume", "inspect", &stage_volume])
            .status
            .success(),
        "the validated stage volume does not exist"
    );

    let apply = volume_restore::RestoreRequest {
        op_id: op_apply.clone(),
        phase: "apply".into(),
        bytes: encrypted.len() as u64,
        sha256: encrypted_sha256,
        spool_file: None,
        stage_id: Some(stage_volume.clone()),
        deadline_unix_ms: volume_restore::unix_ms() + 300_000,
        ..probe_request
    };
    std::fs::write(
        restore_dir.join(format!("{op_apply}{}", volume_restore::REQUEST_SUFFIX)),
        serde_json::to_vec(&apply).unwrap(),
    )
    .unwrap();
    let apply_result_path =
        restore_dir.join(format!("{op_apply}{}", volume_restore::RESULT_SUFFIX));
    let mut apply_result = None;
    for _ in 0..240 {
        runner.tick_restores(std::time::Instant::now()).await;
        if let Ok(bytes) = std::fs::read(&apply_result_path) {
            apply_result =
                Some(serde_json::from_slice::<volume_restore::RestoreResult>(&bytes).unwrap());
            break;
        }
        sleep(Duration::from_millis(250)).await;
    }
    let apply_result = apply_result.expect("apply never produced a result");
    assert_eq!(
        apply_result.status,
        "DONE",
        "{}",
        apply_result.message.as_deref().unwrap_or("")
    );
    assert_eq!(
        apply_result.pre_restore_volume.as_deref(),
        Some(pre_restore_volume.as_str())
    );
    assert_eq!(apply_result.file_count, Some(2));

    let readback = docker_stdout(
        &socket,
        &[
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            &format!("{target_volume}:/data:ro"),
            volume_restore::HELPER_IMAGE,
            "cat",
            "/data/restored.txt",
        ],
    )
    .expect("reading the restored target volume failed");
    assert_eq!(readback.as_bytes(), restored.as_slice());
    let ownership = docker_stdout(
        &socket,
        &[
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            &format!("{target_volume}:/data:ro"),
            volume_restore::HELPER_IMAGE,
            "stat",
            "-c",
            "%u:%g",
            "/data/restored.txt",
        ],
    )
    .expect("reading restored ownership failed");
    assert_eq!(
        ownership, "1234:4321",
        "the restore helper did not preserve archive ownership"
    );
    let root_stat = docker_stdout(
        &socket,
        &[
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            &format!("{target_volume}:/data:ro"),
            volume_restore::HELPER_IMAGE,
            "stat",
            "-c",
            "%u:%g:%a",
            "/data",
        ],
    )
    .expect("reading restored volume root metadata failed");
    assert_eq!(
        root_stat, "1234:4321:750",
        "the restore did not preserve the volume root ownership and mode"
    );
    let nested_readback = docker_stdout(
        &socket,
        &[
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            &format!("{target_volume}:/data:ro"),
            volume_restore::HELPER_IMAGE,
            "cat",
            "/data/nested/payload.bin",
        ],
    )
    .expect("reading a nested restored file failed");
    assert_eq!(nested_readback.as_bytes(), nested);

    assert!(
        !docker_output(&socket, &["volume", "inspect", &stage_volume])
            .status
            .success(),
        "the stage volume survived a successful apply"
    );
    assert!(
        docker_output(&socket, &["volume", "inspect", &pre_restore_volume])
            .status
            .success(),
        "the pre-restore rollback volume was not retained"
    );
    assert!(
        docker_lines(
            &socket,
            &[
                "ps",
                "-aq",
                "--filter",
                &format!("label={}={}", naming::LABEL_CONTAINER, names.container),
            ],
        )
        .is_empty(),
        "a business or restore helper container survived the stopped-volume restore"
    );

    drop(runner);
    drop(cleanup);
}
