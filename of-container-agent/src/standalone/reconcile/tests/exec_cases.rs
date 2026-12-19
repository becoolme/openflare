use super::*;

fn exec_harness() -> Harness {
    let mut h = Harness::new();
    h.runner.exec_helper = Some(crate::standalone::exec_helper::ExecHelper::for_tests());
    h
}

fn exec_request(op: &str) -> exec::ExecRequest {
    exec::ExecRequest {
        op_id: op.into(),
        exec_id: format!("cex_{op}"),
        tenant: "t1".into(),
        container_id: "c1".into(),
        replica: None,
        command: exec::ExecCommand {
            kind: exec::T_READ_FILE.into(),
            path: Some("/etc/os-release".into()),
            database: None,
            user: None,
        },
        timeout_ms: 5_000,
        deadline_unix_ms: exec::unix_ms() + 30_000,
    }
}

fn drop_exec_request(h: &Harness, request: &exec::ExecRequest) -> std::path::PathBuf {
    let dir = exec::dir(&h.runner.config.standalone_dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(format!("{}{}", request.op_id, exec::REQUEST_SUFFIX)),
        serde_json::to_vec(request).unwrap(),
    )
    .unwrap();
    dir
}

async fn settle_exec(h: &mut Harness, dir: &std::path::Path, op: &str) -> exec::ExecResult {
    let path = dir.join(format!("{op}{}", exec::RESULT_SUFFIX));
    for _ in 0..200 {
        h.runner.tick_execs(h.now).await;
        if path.exists() {
            return serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("exec {op} never finished");
}

fn exec_output(exit_code: i64, stdout: &[u8]) -> crate::standalone::docker::ExecOutput {
    crate::standalone::docker::ExecOutput {
        exit_code,
        stdout: stdout.to_vec(),
        stderr: Vec::new(),
        stdout_bytes: stdout.len() as u64,
        stderr_bytes: 0,
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

fn script_exec(h: &Harness, argv: &[&str], output: crate::standalone::docker::ExecOutput) {
    h.docker.state().exec_results.insert(
        argv.iter().map(|part| (*part).to_string()).collect(),
        output,
    );
}

fn helper_mount_path(h: &Harness, instance: &str) -> String {
    let helper_volume = crate::standalone::exec_helper::ExecHelper::for_tests()
        .volume()
        .to_string();
    let state = h.docker.state();
    state.create_bodies[instance]["HostConfig"]["Mounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|mount| mount["Source"] == helper_volume)
        .and_then(|mount| mount["Target"].as_str())
        .expect("instance lacks its helper mount")
        .to_string()
}

fn helper_argv(mount_path: &str, kind: &str, path: &str) -> Vec<String> {
    vec![
        crate::standalone::exec_helper::container_path(mount_path),
        kind.into(),
        path.into(),
        (exec::MAX_STDOUT_BYTES + 1).to_string(),
    ]
}

fn script_helper_exec(
    h: &Harness,
    instance: &str,
    kind: &str,
    path: &str,
    output: crate::standalone::docker::ExecOutput,
) {
    let argv = helper_argv(&helper_mount_path(h, instance), kind, path);
    h.docker.state().exec_results.insert(argv, output);
}

#[tokio::test]
async fn exec_runs_fixed_argv_in_owned_running_instance() {
    let mut h = exec_harness();
    h.runner
        .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
    h.tick(Duration::ZERO).await;
    let instance = h.runner.containers[&("t1".to_string(), "c1".to_string())].instances[0]
        .name
        .clone();
    script_helper_exec(
        &h,
        &instance,
        exec::T_READ_FILE,
        "/etc/os-release",
        exec_output(0, b"NAME=postgis\n"),
    );
    let req = exec_request("op_exec_1");
    let dir = drop_exec_request(&h, &req);
    h.docker.take_calls();
    let result = settle_exec(&mut h, &dir, "op_exec_1").await;
    assert_eq!(result.status, "DONE");
    assert_eq!(result.instance.as_deref(), Some(instance.as_str()));
    assert_eq!(result.exit_code, Some(0));
    let stdout = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        result.stdout_base64.unwrap(),
    )
    .unwrap();
    assert_eq!(stdout, b"NAME=postgis\n");
    let execs = h.docker.state().execs.clone();
    assert_eq!(execs.len(), 1, "{execs:?}");
    assert_eq!(
        execs[0].1,
        helper_argv(
            &helper_mount_path(&h, &instance),
            exec::T_READ_FILE,
            "/etc/os-release",
        )
    );
}

#[tokio::test]
async fn exec_rejects_secret_paths_and_foreign_containers_before_docker() {
    let mut h = exec_harness();
    h.runner
        .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
    h.tick(Duration::ZERO).await;
    h.docker.take_calls();

    let mut secret = exec_request("op_exec_secret");
    secret.command.path = Some("/run/secrets/db-password".into());
    let dir = drop_exec_request(&h, &secret);
    let result = settle_exec(&mut h, &dir, "op_exec_secret").await;
    assert_eq!(result.status, "FAILED");
    assert_eq!(result.code.as_deref(), Some(exec::E_INVALID));

    let mut foreign = exec_request("op_exec_foreign");
    foreign.container_id = "other".into();
    drop_exec_request(&h, &foreign);
    let result = settle_exec(&mut h, &dir, "op_exec_foreign").await;
    assert_eq!(result.status, "FAILED");
    assert_eq!(result.code.as_deref(), Some(exec::E_NOT_FOUND));
    assert!(h.docker.state().execs.is_empty());
}

#[tokio::test]
async fn exec_refuses_canonical_targets_in_forbidden_mounts() {
    let mut h = exec_harness();
    h.runner
        .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
    h.tick(Duration::ZERO).await;
    let instance = h.runner.containers[&("t1".to_string(), "c1".to_string())].instances[0]
        .name
        .clone();
    h.docker.take_calls();

    for (op, kind, input) in [
        (
            "op_exec_secret_link",
            exec::T_LIST_DIRECTORY,
            "/app/secrets",
        ),
        ("op_exec_proc_link", exec::T_READ_FILE, "/app/proc-environ"),
        ("op_exec_sys_link", exec::T_LIST_DIRECTORY, "/app/sys"),
        ("op_exec_dev_link", exec::T_READ_FILE, "/app/null"),
    ] {
        script_helper_exec(
            &h,
            &instance,
            kind,
            input,
            exec_output(exec::HELPER_EXIT_FORBIDDEN, b""),
        );
        let mut request = exec_request(op);
        request.command.kind = kind.into();
        request.command.path = Some(input.into());
        let dir = drop_exec_request(&h, &request);
        let result = settle_exec(&mut h, &dir, op).await;
        assert_eq!(result.status, "FAILED", "{op}");
        assert_eq!(result.code.as_deref(), Some(exec::E_FORBIDDEN), "{op}");
    }

    let execs = h.docker.state().execs.clone();
    assert_eq!(execs.len(), 4, "{execs:?}");
    let mount_path = helper_mount_path(&h, &instance);
    assert!(crate::standalone::exec_helper::valid_mount_path(
        &mount_path
    ));
    let helper = crate::standalone::exec_helper::container_path(&mount_path);
    assert!(
        execs
            .iter()
            .all(|(_, argv)| argv.first().map(String::as_str) == Some(helper.as_str())),
        "filesystem mediation must invoke only the trusted helper: {execs:?}"
    );
}

#[tokio::test]
async fn filesystem_exec_passes_lexical_paths_only_to_the_trusted_helper() {
    let mut h = exec_harness();
    h.runner
        .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
    h.tick(Duration::ZERO).await;
    let instance = h.runner.containers[&("t1".to_string(), "c1".to_string())].instances[0]
        .name
        .clone();
    h.docker.take_calls();

    script_helper_exec(
        &h,
        &instance,
        exec::T_READ_FILE,
        "/app/data-link/file.txt",
        exec_output(0, b"inside the volume\n"),
    );
    let mut request = exec_request("op_exec_allowed_link");
    request.command.path = Some("/app/data-link/file.txt".into());
    let dir = drop_exec_request(&h, &request);
    let result = settle_exec(&mut h, &dir, "op_exec_allowed_link").await;
    assert_eq!(result.status, "DONE");
    assert_eq!(result.exit_code, Some(0));

    script_helper_exec(
        &h,
        &instance,
        exec::T_LIST_DIRECTORY,
        "/app/data-link",
        exec_output(0, b"total 0\n"),
    );
    let mut list_request = exec_request("op_exec_allowed_list");
    list_request.command.kind = exec::T_LIST_DIRECTORY.into();
    list_request.command.path = Some("/app/data-link".into());
    let dir = drop_exec_request(&h, &list_request);
    let list_result = settle_exec(&mut h, &dir, "op_exec_allowed_list").await;
    assert_eq!(list_result.status, "DONE", "{list_result:?}");

    let execs = h.docker.state().execs.clone();
    assert_eq!(
        execs[0].1,
        helper_argv(
            &helper_mount_path(&h, &instance),
            exec::T_READ_FILE,
            "/app/data-link/file.txt",
        ),
        "the lexical path belongs inside the trusted helper: {execs:?}"
    );
    assert_eq!(
        execs[1].1,
        helper_argv(
            &helper_mount_path(&h, &instance),
            exec::T_LIST_DIRECTORY,
            "/app/data-link",
        ),
        "the lexical path belongs inside the trusted helper: {execs:?}"
    );
}

#[tokio::test]
async fn postgres_dump_does_not_use_path_resolution() {
    let mut h = exec_harness();
    h.runner
        .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
    h.tick(Duration::ZERO).await;
    h.docker.take_calls();

    let argv = [
        "pg_dump",
        "--no-password",
        "--format=plain",
        "--username=postgres",
        "--dbname=app",
    ];
    script_exec(&h, &argv, exec_output(0, b"CREATE TABLE t;\n"));
    let mut request = exec_request("op_exec_pg_dump");
    request.command = exec::ExecCommand {
        kind: exec::T_POSTGRES_DUMP.into(),
        path: None,
        database: Some("app".into()),
        user: Some("postgres".into()),
    };
    let dir = drop_exec_request(&h, &request);
    let result = settle_exec(&mut h, &dir, "op_exec_pg_dump").await;
    assert_eq!(result.status, "DONE", "{result:?}");
    assert_eq!(result.exit_code, Some(0), "{result:?}");

    let execs = h.docker.state().execs.clone();
    assert_eq!(execs.len(), 1, "{execs:?}");
    assert_eq!(
        execs[0].1,
        argv.iter()
            .map(|part| (*part).to_string())
            .collect::<Vec<_>>(),
        "postgresDump must keep its fixed argv and never invoke realpath"
    );
}

#[test]
fn exec_helper_digest_changes_host_fingerprint_not_app_hash() {
    let mut h = exec_harness();
    let spec = container("c1", "d1");
    let with = h.runner.target_fingerprint("t1", &spec).unwrap();
    h.runner.exec_helper = None;
    let without = h.runner.target_fingerprint("t1", &spec).unwrap();
    assert_ne!(with.hash, without.hash);
    assert_eq!(with.app_hash, without.app_hash);
    assert_ne!(with.host_hash, without.host_hash);
}

#[tokio::test]
async fn exec_helper_introduction_uses_bounded_host_migration() {
    let mut h = Harness::with_config(|config| config.host_rollout_concurrency = 1);
    h.runner.exec_helper = None;
    let spec = with_fast_health(stateless(1));
    h.runner
        .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
    h.tick(Duration::ZERO).await;
    h.mark_all_healthy();
    h.tick(Duration::from_secs(1)).await;
    let old = live_containers(&h, "c1");
    assert_eq!(old.len(), 1);
    let old = old[0].clone();

    let helper = crate::standalone::exec_helper::ExecHelper::for_tests();
    let helper_volume = helper.volume().to_string();
    assert!(h.docker.state().create_bodies[&old]["HostConfig"]["Mounts"]
        .as_array()
        .unwrap()
        .iter()
        .all(|mount| mount["Source"] != helper_volume));

    h.restart(|_| {});
    h.runner.exec_helper = Some(helper);
    h.runner
        .set_assignment(assignment(vec![spec]), Inputs::default());
    let calls = h.tick(Duration::from_secs(1)).await;
    assert_eq!(count_calls(&calls, "create ofc-"), 1, "{calls:?}");
    assert_eq!(count_calls(&calls, "stop ofc-"), 0, "{calls:?}");
    assert!(h.runner.containers[&("t1".to_string(), "c1".to_string())]
        .host_migration
        .is_some());
    assert!(h.docker.state().containers[&old].running);

    let names = live_containers(&h, "c1");
    assert_eq!(names.len(), 2, "{names:?}");
    let replacement = names
        .iter()
        .find(|name| **name != old)
        .expect("helper replacement missing")
        .clone();
    assert!(
        h.docker.state().create_bodies[&replacement]["HostConfig"]["Mounts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|mount| mount["Source"] == helper_volume)
    );

    h.mark_all_healthy();
    let calls = h.tick(Duration::from_secs(1)).await;
    assert!(
        calls.iter().any(|call| call == &format!("stop {old}")),
        "{calls:?}"
    );
    assert!(h
        .docker
        .state()
        .containers
        .get(&old)
        .is_none_or(|c| !c.running));
    assert!(h.runner.containers[&("t1".to_string(), "c1".to_string())]
        .host_migration
        .is_none());
}

#[tokio::test]
async fn filesystem_exec_uses_the_adopted_mount_after_a_runner_restart() {
    let mut h = exec_harness();
    h.runner
        .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
    h.tick(Duration::ZERO).await;
    let instance = h.runner.containers[&("t1".to_string(), "c1".to_string())].instances[0]
        .name
        .clone();
    script_helper_exec(
        &h,
        &instance,
        exec::T_READ_FILE,
        "/etc/os-release",
        exec_output(0, b"NAME=postgis\n"),
    );

    h.restart(|_| {});
    h.runner
        .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
    h.tick(Duration::ZERO).await;
    assert!(
        h.runner.containers[&("t1".to_string(), "c1".to_string())]
            .instances
            .iter()
            .any(|candidate| candidate.name == instance),
        "restart did not adopt the original instance"
    );

    let req = exec_request("op_exec_adopted");
    let dir = drop_exec_request(&h, &req);
    let result = settle_exec(&mut h, &dir, "op_exec_adopted").await;
    assert_eq!(result.status, "DONE", "{result:?}");
    assert_eq!(result.instance.as_deref(), Some(instance.as_str()));
}

#[tokio::test]
async fn filesystem_exec_fails_closed_without_the_current_helper_mount() {
    let mut h = exec_harness();
    h.runner
        .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
    h.tick(Duration::ZERO).await;
    h.runner
        .containers
        .get_mut(&("t1".to_string(), "c1".to_string()))
        .unwrap()
        .instances[0]
        .exec_helper_digest = None;
    h.docker.take_calls();
    let req = exec_request("op_exec_old_instance");
    let dir = drop_exec_request(&h, &req);
    let result = settle_exec(&mut h, &dir, "op_exec_old_instance").await;
    assert_eq!(result.status, "FAILED");
    assert_eq!(result.code.as_deref(), Some(exec::E_EXEC));
    assert!(h.docker.state().execs.is_empty());
}

#[tokio::test]
async fn filesystem_exec_prefers_a_replica_with_the_current_helper_mount() {
    let mut h = exec_harness();
    let mut spec = container("c1", "d1");
    spec.replicas = 2;
    h.runner
        .set_assignment(assignment(vec![spec]), Inputs::default());
    h.tick(Duration::ZERO).await;
    let (replica_names, current_replica) = {
        let state = h
            .runner
            .containers
            .get_mut(&("t1".to_string(), "c1".to_string()))
            .unwrap();
        assert_eq!(state.instances.len(), 2);
        let replica_names: Vec<String> = state
            .instances
            .iter()
            .map(|instance| instance.name.clone())
            .collect();
        state.instances[0].exec_helper_digest = None;
        (replica_names, state.instances[1].name.clone())
    };
    let mount_paths: Vec<String> = replica_names
        .iter()
        .map(|instance| helper_mount_path(&h, instance))
        .collect();
    assert!(
        mount_paths
            .iter()
            .all(|path| crate::standalone::exec_helper::valid_mount_path(path)),
        "{mount_paths:?}"
    );
    assert_ne!(mount_paths[0], mount_paths[1]);
    script_helper_exec(
        &h,
        &current_replica,
        exec::T_READ_FILE,
        "/etc/os-release",
        exec_output(0, b"NAME=postgis\n"),
    );
    let req = exec_request("op_exec_current_replica");
    let dir = drop_exec_request(&h, &req);
    let result = settle_exec(&mut h, &dir, "op_exec_current_replica").await;
    assert_eq!(result.status, "DONE", "{result:?}");
    assert_eq!(result.instance.as_deref(), Some(current_replica.as_str()));
}

#[tokio::test]
async fn exec_reports_no_running_instance() {
    let mut h = exec_harness();
    h.runner
        .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
    h.tick(Duration::ZERO).await;
    let instance = h.runner.containers[&("t1".to_string(), "c1".to_string())].instances[0]
        .name
        .clone();
    h.docker.exit(&instance, 1);
    let req = exec_request("op_exec_down");
    let dir = drop_exec_request(&h, &req);
    let result = settle_exec(&mut h, &dir, "op_exec_down").await;
    assert_eq!(result.status, "FAILED");
    assert_eq!(result.code.as_deref(), Some(exec::E_NOT_FOUND));
    assert!(h.docker.state().execs.is_empty());
}
