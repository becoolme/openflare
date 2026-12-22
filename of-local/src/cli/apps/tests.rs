use super::*;

fn s(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| v.to_string()).collect()
}

#[test]
fn app_names() {
    assert!(valid_app_name("my-app"));
    assert!(!valid_app_name("-a"));
    assert!(!valid_app_name("A"));
    assert_eq!(
        app_name_from_dir("My_Cool App").as_deref(),
        Some("my-cool-app")
    );
    assert_eq!(app_name_from_dir("__x__").as_deref(), Some("x"));
    assert_eq!(app_name_from_dir("___"), None);
    let long = "a".repeat(70);
    assert_eq!(app_name_from_dir(&long).unwrap().len(), 63);
}

#[test]
fn build_args_are_validated() {
    assert_eq!(
        parse_build_arg("NODE_ENV=production").unwrap(),
        ("NODE_ENV".into(), "production".into())
    );
    assert_eq!(parse_build_arg("A=").unwrap(), ("A".into(), String::new()));
    assert!(parse_build_arg("1A=x").is_err());
    assert!(parse_build_arg("NOVALUE").is_err());
    assert!(parse_build_arg("A-B=x").is_err());
}

#[test]
fn deploy_options_parse() {
    let args = s(&[
        "deploy",
        "./site",
        "--name",
        "web",
        "--build-arg",
        "A=1",
        "--build-arg=B=2",
        "--port",
        "3000",
        "--detach",
    ]);
    let pos = s(&["deploy", "./site"]);
    let opts = parse_deploy_options(&args, &pos).unwrap();
    assert_eq!(opts.path, PathBuf::from("./site"));
    assert_eq!(opts.name.as_deref(), Some("web"));
    assert_eq!(
        opts.build_args,
        vec![("A".into(), "1".into()), ("B".into(), "2".into())]
    );
    assert_eq!(opts.port, Some(3000));
    assert!(opts.detach);
    assert_eq!(
        opts.ready_timeout,
        Duration::from_secs(DEFAULT_READY_TIMEOUT_SECS)
    );

    let dup = s(&["deploy", "--build-arg", "A=1", "--build-arg", "A=2"]);
    assert!(parse_deploy_options(&dup, &s(&["deploy"])).is_err());
    let bad_port = s(&["deploy", "--port", "70000"]);
    assert!(parse_deploy_options(&bad_port, &s(&["deploy"])).is_err());
    let both = s(&["deploy", "--eject", "--print-dockerfile"]);
    assert!(parse_deploy_options(&both, &s(&["deploy"])).is_err());
    let bad_name = s(&["deploy", "--name", "Web"]);
    assert!(parse_deploy_options(&bad_name, &s(&["deploy"])).is_err());
}

#[test]
fn source_bodies_match_the_plane_schema() {
    let mut opts = DeployOptions {
        target: Some("runtime".into()),
        build_args: vec![("A".into(), "1".into())],
        port: Some(8080),
        ..Default::default()
    };
    assert_eq!(
        upload_source(
            "upl_1",
            &Strategy::Dockerfile("docker/Dockerfile".into()),
            &opts
        ),
        serde_json::json!({
            "upload": "upl_1",
            "strategy": "dockerfile",
            "dockerfile": "docker/Dockerfile",
            "target": "runtime",
            "buildArgs": {"A": "1"},
        })
    );
    opts.target = None;
    opts.build_args.clear();
    assert_eq!(
        upload_source("upl_1", &Strategy::Generated, &opts),
        serde_json::json!({
            "upload": "upl_1",
            "strategy": "generated",
            "overrides": {"port": 8080},
        })
    );
    opts.port = None;
    assert_eq!(
        upload_source("upl_1", &Strategy::Generated, &opts),
        serde_json::json!({"upload": "upl_1", "strategy": "generated"})
    );
    assert_eq!(
        create_app_body("web", 3000, "basic", serde_json::json!({"upload": "upl_1"})),
        serde_json::json!({
            "name": "web",
            "ports": [{"name": "http", "containerPort": 3000, "protocol": "http"}],
            "instance": "basic",
            "autoDomain": true,
            "source": {"upload": "upl_1"},
        })
    );
}

#[test]
fn build_settings_parse() {
    let settings = parse_build_settings(&serde_json::json!({
        "enabled": true, "maxUploadBytes": 1024, "uploadTtlMs": 1
    }))
    .unwrap();
    assert_eq!(
        settings,
        BuildSettings {
            enabled: true,
            max_upload_bytes: 1024
        }
    );
    assert!(parse_build_settings(&serde_json::json!({"enabled": true})).is_err());
}

#[test]
fn detection_preview_parses_plan_and_failure() {
    let plan = serde_json::json!({
        "plan": {"ok": true, "plan": {
            "strategy": "generated",
            "dockerfile": "FROM node:22\n",
            "dockerignore": "node_modules\n",
            "evidence": ["package.json depends on next"],
            "port": 3000,
            "detection": {"framework": "next", "confidence": "high", "evidence": []}
        }},
        "dockerfilePresent": false,
        "portHint": 3000,
        "portHintSource": "detection"
    });
    let (detection, hint) = parse_detection(&plan).unwrap();
    assert_eq!(hint, Some(3000));
    assert_eq!(
        detection,
        Detection::Plan {
            strategy: "generated".into(),
            framework: Some("next".into()),
            confidence: Some("high".into()),
            evidence: vec!["package.json depends on next".into()],
            dockerfile: Some("FROM node:22\n".into()),
            dockerignore: Some("node_modules\n".into()),
            port: Some(3000),
        }
    );

    let failed = serde_json::json!({
        "plan": {"ok": false, "error": {
            "code": "NO_FRAMEWORK_DETECTED",
            "message": "nothing matched",
            "checked": ["Dockerfile", "package.json", "go.mod"]
        }},
        "dockerfilePresent": false, "portHint": null, "portHintSource": null
    });
    let (detection, hint) = parse_detection(&failed).unwrap();
    assert_eq!(hint, None);
    let Detection::Failed {
        code,
        message,
        checked,
    } = detection
    else {
        panic!("expected failure");
    };
    let text = detection_failure_message(&code, &message, &checked);
    assert!(text.contains("[NO_FRAMEWORK_DETECTED]"), "{text}");
    assert!(
        text.contains("checked: Dockerfile, package.json, go.mod"),
        "{text}"
    );
}

#[test]
fn deployment_states() {
    assert_eq!(
        deployment_state(&serde_json::json!({"status": "BUILDING"})),
        RolloutState::Building
    );
    assert_eq!(
        deployment_state(&serde_json::json!({"status": "ACTIVE"})),
        RolloutState::Built
    );
    assert_eq!(
        deployment_state(&serde_json::json!({
            "status": "FAILED",
            "error": {"code": "OF_BUILD_FAILED", "message": "exit 1"}
        })),
        RolloutState::Failed("deployment failed [OF_BUILD_FAILED]: exit 1".into())
    );
}

#[test]
fn runtime_readiness() {
    let ready = serde_json::json!({"runtime": {
        "deploymentId": "d1", "desiredReplicas": 1, "readyReplicas": 1, "error": null
    }});
    assert_eq!(runtime_ready(&ready, "d1"), Ok(true));
    assert_eq!(runtime_ready(&ready, "d2"), Ok(false));
    let pending = serde_json::json!({"runtime": {
        "deploymentId": "d1", "desiredReplicas": 2, "readyReplicas": 1
    }});
    assert_eq!(runtime_ready(&pending, "d1"), Ok(false));
    assert_eq!(
        runtime_ready(&serde_json::json!({"runtime": null}), "d1"),
        Ok(false)
    );
    let broken = serde_json::json!({"runtime": {
        "deploymentId": "d1", "desiredReplicas": 1, "readyReplicas": 0,
        "error": "CrashLoopBackOff"
    }});
    assert!(runtime_ready(&broken, "d1")
        .unwrap_err()
        .contains("CrashLoopBackOff"));
}

#[test]
fn auth_errors_get_a_hint() {
    let err = map_auth_error("plane API HTTP 401: unauthorized".into());
    assert!(err.contains("of login"), "{err}");
    let err = map_auth_error("plane API HTTP 403: forbidden".into());
    assert!(err.contains("containers:write"), "{err}");
    assert_eq!(map_auth_error("other".into()), "other");
}

#[test]
fn log_rows_format() {
    let row = serde_json::json!({"tsMs": 0, "level": "info", "message": "hi\u{1b}[31m"});
    let text = format_log_row(&row);
    assert!(
        text.starts_with("1970-01-01T00:00:00.000Z info  hi"),
        "{text}"
    );
    assert!(!text.contains('\u{1b}'), "{text}");
}
