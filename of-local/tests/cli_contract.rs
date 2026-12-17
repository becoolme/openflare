//! CLI contract tests: the generated docs catalog and the cross-command
//! behaviour rules from the CLI audit (issue #328).

use of_local::plane::{save_config, PlaneConfig, PlaneProfile};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use of_local::{InitParams, OfLocal};

fn of() -> &'static str {
    env!("CARGO_BIN_EXE_of")
}

struct Sandbox {
    dir: tempfile::TempDir,
}

impl Sandbox {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn config_home(&self) -> PathBuf {
        self.path().join("config")
    }

    fn worker(&self, name: &str, main: &str, main_body: &str) -> PathBuf {
        let dir = self.path().join(name);
        std::fs::create_dir_all(&dir).expect("worker dir");
        std::fs::write(
            dir.join("of.toml"),
            format!(
                "name = \"{name}\"\nmainModule = \"{main}\"\ncompatibilityDate = \"2024-09-25\"\n"
            ),
        )
        .expect("of.toml");
        if !main_body.is_empty() {
            std::fs::write(dir.join(main), main_body).expect("main module");
        }
        dir
    }
}

fn run(args: &[String], envs: &[(&str, &Path)]) -> Output {
    let mut command = Command::new(of());
    command.args(args).stdin(Stdio::null());
    command.env(
        "OF_CONFIG_HOME",
        envs.first().map(|(_, p)| *p).unwrap_or(Path::new("")),
    );
    for (key, value) in envs {
        command.env(key, value);
    }
    command.output().expect("run of")
}

fn run_with_config(sandbox: &Sandbox, args: &[String], stdin: &[u8]) -> Output {
    use std::io::Write;
    let mut child = Command::new(of())
        .args(args)
        .env("OF_CONFIG_HOME", sandbox.config_home())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn of");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(stdin)
        .expect("write stdin");
    child.wait_with_output().expect("wait of")
}

fn run_with_isolated_plane_env(sandbox: &Sandbox, args: &[String]) -> Output {
    Command::new(of())
        .args(args)
        .env("OF_CONFIG_HOME", sandbox.config_home())
        .env_remove("OF_PROFILE")
        .env_remove("OF_PLANE_URL")
        .stdin(Stdio::null())
        .output()
        .expect("run of")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn catalog_json(sandbox: &Sandbox) -> serde_json::Value {
    let out = run(
        &["__catalog".into(), "--json".into()],
        &[("OF_CONFIG_HOME", sandbox.path())],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    serde_json::from_slice(&out.stdout).expect("catalog JSON")
}

const BEGIN: &str = "<!-- BEGIN OF CLI CATALOG -->";
const END: &str = "<!-- END OF CLI CATALOG -->";

#[test]
fn catalog_is_a_single_json_document() {
    let sandbox = Sandbox::new();
    let catalog = catalog_json(&sandbox);
    assert_eq!(catalog["schemaVersion"], 1);
    let commands = catalog["commands"].as_array().expect("commands");
    assert!(commands.len() > 100, "catalog is suspiciously small");
    for command in commands {
        assert!(command["command"].as_str().is_some());
        assert!(command["path"]
            .as_array()
            .is_some_and(|path| !path.is_empty()));
        assert!(command["flags"].is_array());
    }
}

#[test]
fn catalog_classifies_every_command_for_json_output() {
    let sandbox = Sandbox::new();
    let catalog = catalog_json(&sandbox);
    let commands = catalog["commands"].as_array().expect("commands");
    let reasons = [
        "interactive",
        "long-running",
        "payload-output",
        "streaming-output",
        "write-command-pending",
    ];
    let mut json_commands = 0;
    for command in commands {
        let name = command["command"].as_str().expect("command name");
        let has_json = command["flags"]
            .as_array()
            .expect("flags")
            .iter()
            .any(|flag| flag["name"] == "--json");
        let exemption = command["jsonExemption"].as_str();
        assert!(
            has_json ^ exemption.is_some(),
            "{name} must declare --json or exactly one jsonExemption (flags={}, exemption={exemption:?})",
            command["flags"]
        );
        if let Some(reason) = exemption {
            assert!(
                reasons.contains(&reason),
                "{name} has unknown exemption {reason}"
            );
        } else {
            json_commands += 1;
        }
    }
    assert!(
        json_commands >= 60,
        "the read-only JSON pass unexpectedly shrank to {json_commands} commands"
    );
    for name in [
        "analytics query",
        "containers logs",
        "d1 list",
        "health",
        "kv key get",
        "profiles",
        "probe",
        "r2 object get",
        "status",
        "versions list",
        "whoami",
        "workflows instances",
    ] {
        let command = commands
            .iter()
            .find(|entry| entry["command"] == name)
            .unwrap_or_else(|| panic!("{name} missing from catalog"));
        assert!(
            command["jsonExemption"].is_null(),
            "{name} should accept --json: {command}"
        );
    }
}

#[test]
fn json_failures_write_structured_stderr_without_stdout() {
    let sandbox = Sandbox::new();
    let out =
        run_with_isolated_plane_env(&sandbox, &["no-such-command-1167".into(), "--json".into()]);
    assert!(!out.status.success());
    assert!(
        out.stdout.is_empty(),
        "failed --json command wrote to stdout: {}",
        text(&out.stdout)
    );
    let error: serde_json::Value =
        serde_json::from_slice(&out.stderr).expect("structured error on stderr");
    assert_eq!(error["error"]["code"], "USAGE", "{error}");
    assert!(
        error["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("unknown command")),
        "{error}"
    );
    assert!(
        !text(&out.stderr).starts_with("of: "),
        "plain error prefix leaked into JSON mode"
    );
}

#[test]
fn plane_failures_keep_the_plane_error_code_in_json_mode() {
    let sandbox = Sandbox::new();
    let plane = fixed_plane(
        "403 Forbidden",
        r#"{"error":{"code":"OF_FORBIDDEN","message":"missing scope d1:read"}}"#,
    );
    save_doctor_profile(&sandbox, &plane);
    let out = run_with_isolated_plane_env(&sandbox, &["d1".into(), "list".into(), "--json".into()]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty(), "{}", text(&out.stdout));
    let error: serde_json::Value =
        serde_json::from_slice(&out.stderr).expect("structured error on stderr");
    assert_eq!(error["error"]["code"], "OF_FORBIDDEN", "{error}");
    assert_eq!(error["error"]["details"]["status"], 403, "{error}");
}

#[test]
fn profiles_json_is_one_document_even_when_empty() {
    let sandbox = Sandbox::new();
    let out = run_with_isolated_plane_env(&sandbox, &["profiles".into(), "--json".into()]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let value: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("profiles JSON document");
    assert!(value["currentProfile"].is_null(), "{value}");
    assert_eq!(value["profiles"], serde_json::json!([]));
}

#[test]
fn probe_json_reports_the_checked_file() {
    let sandbox = Sandbox::new();
    let file = sandbox.path().join("ready");
    std::fs::write(&file, b"x").expect("probe file");
    let out = run_with_isolated_plane_env(
        &sandbox,
        &[
            "probe".into(),
            "--file".into(),
            file.display().to_string(),
            "--json".into(),
        ],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let value: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("probe JSON document");
    assert_eq!(value["file"], file.display().to_string());
    assert_eq!(value["bytes"], 1);
}

#[test]
fn r2_json_rejects_raw_stdout_output() {
    let sandbox = Sandbox::new();
    let out = run_with_isolated_plane_env(
        &sandbox,
        &[
            "r2".into(),
            "object".into(),
            "get".into(),
            "key".into(),
            "--bucket".into(),
            "bucket".into(),
            "--pipe".into(),
            "--json".into(),
        ],
    );
    assert!(!out.status.success());
    assert!(out.stdout.is_empty(), "{}", text(&out.stdout));
    let error: serde_json::Value =
        serde_json::from_slice(&out.stderr).expect("structured error on stderr");
    assert_eq!(error["error"]["code"], "CLI_ERROR", "{error}");
    assert!(
        error["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("raw object output")),
        "{error}"
    );
}

#[test]
fn docs_catalog_matches_the_binary() {
    let out = run(
        &["__catalog".into(), "--markdown".into()],
        &[("OF_CONFIG_HOME", Path::new(""))],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let generated = text(&out.stdout);
    let docs = include_str!("../../docs/cli-reference.md");
    let start = docs.find(BEGIN).expect("begin marker in docs");
    let end = docs.find(END).expect("end marker in docs") + END.len();
    assert_eq!(
        &docs[start..end],
        generated.trim_end(),
        "docs/cli-reference.md is stale; regenerate the catalog with \
         `cargo run -p of-local --bin of -- __catalog --markdown`"
    );
}

#[test]
fn catalog_documents_resource_and_control_plane_flags() {
    let sandbox = Sandbox::new();
    let catalog = catalog_json(&sandbox);
    let commands = catalog["commands"].as_array().expect("commands");
    let expected: &[(&str, &[&str])] = &[
        ("kv namespace delete", &["--profile", "--yes"]),
        ("r2 bucket delete", &["--wait-ms", "--profile", "--yes"]),
        ("d1 delete", &["--wait-ms", "--profile", "--yes"]),
        (
            "queues create",
            &[
                "--delivery-delay-seconds",
                "--delivery-delay-secs",
                "--profile",
            ],
        ),
        ("vectorize delete", &["--wait-ms", "--profile", "--yes"]),
        (
            "workflows upsert",
            &[
                "--worker",
                "--class-name",
                "--binding",
                "--limits-steps",
                "--script-name",
                "--profile",
            ],
        ),
        (
            "durable-objects transfer",
            &[
                "--worker",
                "--from-script",
                "--from",
                "--to",
                "--profile",
                "--yes",
            ],
        ),
        (
            "hyperdrive create",
            &["--origin", "--user", "--no-caching", "--profile"],
        ),
        (
            "pg update",
            &[
                "--endpoint",
                "--tenant-slug",
                "--read-only",
                "--read-write",
                "--profile",
            ],
        ),
        ("containers templates", &["--profile"]),
        ("containers builds", &["--limit", "--profile"]),
        ("containers builds logs", &["--follow", "--profile"]),
        ("containers build-env list", &["--profile"]),
        ("containers build-env set", &["--profile", "--secret"]),
        ("containers build-env delete", &["--profile", "--yes"]),
        (
            "containers source connect",
            &[
                "--installation",
                "--repo",
                "--branch",
                "--root",
                "--dockerfile",
                "--target",
                "--build-arg",
                "--profile",
            ],
        ),
        ("containers source show", &["--profile"]),
        ("containers source disconnect", &["--profile"]),
    ];
    for (command, flags) in expected {
        let spec = commands
            .iter()
            .find(|entry| entry["command"] == *command)
            .unwrap_or_else(|| panic!("{command} missing from catalog"));
        let names: Vec<&str> = spec["flags"]
            .as_array()
            .expect("flags")
            .iter()
            .filter_map(|flag| flag["name"].as_str())
            .collect();
        for flag in *flags {
            assert!(
                names.contains(flag),
                "{command} does not document {flag}: {names:?}"
            );
        }
    }
}

#[test]
fn containers_help_lists_build_env_commands() {
    let out = run(
        &["containers".into(), "--help".into()],
        &[("OF_CONFIG_HOME", Path::new(""))],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let help = text(&out.stdout);
    for line in [
        "of containers build-env list <name>",
        "of containers build-env set <name> KEY=VALUE",
        "of containers build-env set <name> KEY --secret",
        "of containers build-env delete <name> KEY",
    ] {
        assert!(help.contains(line), "missing {line} in:\n{help}");
    }
}

#[test]
fn containers_create_catalog_exposes_only_secret_file() {
    let sandbox = Sandbox::new();
    let catalog = catalog_json(&sandbox);
    let commands = catalog["commands"].as_array().expect("commands");
    let spec = commands
        .iter()
        .find(|entry| entry["command"] == "containers create")
        .expect("containers create in catalog");
    let names: Vec<&str> = spec["flags"]
        .as_array()
        .expect("flags")
        .iter()
        .filter_map(|flag| flag["name"].as_str())
        .collect();
    assert!(names.contains(&"--secret-file"), "{names:?}");
    assert!(!names.contains(&"--secret"), "{names:?}");
}

#[test]
fn catalog_is_hidden_from_user_help() {
    for args in [vec!["--help"], vec!["help", "--all"]] {
        let out = run(
            &args.into_iter().map(str::to_string).collect::<Vec<_>>(),
            &[("OF_CONFIG_HOME", Path::new(""))],
        );
        assert!(out.status.success());
        assert!(!text(&out.stdout).contains("__catalog"));
    }
}

#[test]
fn unknown_flags_are_rejected_with_the_offending_token_and_suggestion() {
    let sandbox = Sandbox::new();
    let cases: &[(&[&str], &str, Option<&str>)] = &[
        (&["profiles", "--bogus-flag-xyz"], "--bogus-flag-xyz", None),
        (
            &["deploy", "--proflie", "prod"],
            "--proflie",
            Some("did you mean '--profile'?"),
        ),
        (
            &["kv", "key", "get", "key", "--namespaec-id", "x"],
            "--namespaec-id",
            Some("did you mean '--namespace-id'?"),
        ),
        (
            &["r2", "object", "get", "--buckt", "b"],
            "--buckt",
            Some("did you mean '--bucket'?"),
        ),
        (&["containers", "list", "--bogus"], "--bogus", None),
        (&["versions", "prune", "--bogus"], "--bogus", None),
    ];
    for (case, token, suggestion) in cases {
        let args: Vec<String> = case.iter().map(|part| part.to_string()).collect();
        let out = run_with_config(&sandbox, &args, b"");
        assert!(
            !out.status.success(),
            "`of {}` accepted an unknown flag",
            case.join(" ")
        );
        let stderr = text(&out.stderr);
        assert!(
            stderr.contains(token),
            "`of {}` did not name {token}: {stderr}",
            case.join(" ")
        );
        assert!(
            stderr.contains("usage:") && stderr.contains("of "),
            "`of {}` did not print the command usage: {stderr}",
            case.join(" ")
        );
        if let Some(suggestion) = suggestion {
            assert!(
                stderr.contains(suggestion),
                "`of {}` did not suggest {suggestion}: {stderr}",
                case.join(" ")
            );
        }
    }
}

#[test]
fn unexpected_positionals_are_rejected_with_the_offending_token() {
    let sandbox = Sandbox::new();
    for (case, extra) in [
        (vec!["profiles", "unexpected"], "unexpected"),
        (vec!["containers", "list", "unexpected"], "unexpected"),
        (vec!["r2", "bucket", "list", "unexpected"], "unexpected"),
        (
            vec!["r2", "object", "get", "key", "extra", "--bucket", "b"],
            "extra",
        ),
    ] {
        let args: Vec<String> = case.iter().map(|part| part.to_string()).collect();
        let out = run_with_config(&sandbox, &args, b"");
        assert!(
            !out.status.success(),
            "`of {}` accepted an extra positional",
            case.join(" ")
        );
        let stderr = text(&out.stderr);
        assert!(
            stderr.contains(&format!("unexpected argument '{extra}'")),
            "`of {}` did not name {extra}: {stderr}",
            case.join(" ")
        );
    }
}

#[test]
fn subcommand_typos_name_the_token_and_suggest_corrections() {
    let cases: &[(&[&str], &str, &str)] = &[
        (
            &["kv", "namspace", "list"],
            "unknown kv subcommand 'namspace' \u{2014} did you mean 'namespace'?",
            "valid kv subcommands: namespace, key, bulk",
        ),
        (
            &["r2", "buckt", "list"],
            "unknown r2 subcommand 'buckt' \u{2014} did you mean 'bucket'?",
            "valid r2 subcommands: bucket, object",
        ),
        (
            &["d1", "migratios", "list", "cli-db"],
            "unknown d1 subcommand 'migratios' \u{2014} did you mean 'migrations'?",
            "valid d1 subcommands: list, create, delete, query, execute, migrations, promote, time-travel, promotions, stats, info, export, import",
        ),
        (
            &["d1", "migrations", "appl", "cli-db"],
            "unknown d1 migrations subcommand 'appl' \u{2014} did you mean 'apply'?",
            "valid d1 migrations subcommands: list, status, apply, create",
        ),
        (
            &["queues", "sed", "queue", "body"],
            "unknown queues subcommand 'sed' \u{2014} did you mean 'send'?",
            "valid queues subcommands: consumer, pull, ack, list, create, delete, update, send, stats",
        ),
        (
            &["queues", "consumer", "htp", "add", "queue"],
            "unknown queues consumer subcommand 'htp' \u{2014} did you mean 'http'?",
            "valid queues consumer subcommands: http",
        ),
        (
            &["vectorize", "lst"],
            "unknown vectorize subcommand 'lst' \u{2014} did you mean 'list'?",
            "valid vectorize subcommands: list, create, delete",
        ),
        (
            &["hyperdrive", "lst"],
            "unknown hyperdrive subcommand 'lst' \u{2014} did you mean 'list'?",
            "valid hyperdrive subcommands: list, create, get, delete, credential",
        ),
        (
            &["pg", "lst"],
            "unknown pg subcommand 'lst' \u{2014} did you mean 'list'?",
            "valid pg subcommands: list, create, get, update, delete, credential",
        ),
        (
            &["k2", "crete", "stream"],
            "unknown k2 subcommand 'crete' \u{2014} did you mean 'create'?",
            "valid k2 subcommands: list, create, get, delete, subscribe, subscriptions, unsubscribe, consume, ack, nack, extend, config, configure",
        ),
        (
            &["containers", "creat", "web"],
            "unknown containers subcommand 'creat' \u{2014} did you mean 'create'?",
            "valid containers subcommands: list, info, templates, build-env, create, delete, restart, rollback, deployments, logs, builds, source",
        ),
        (
            &["containers", "build-env", "lst", "web"],
            "unknown containers build-env subcommand 'lst' \u{2014} did you mean 'list'?",
            "valid containers build-env subcommands: list, set, delete",
        ),
        (
            &["containers", "source", "shw", "web"],
            "unknown containers source subcommand 'shw' \u{2014} did you mean 'show'?",
            "valid containers source subcommands: show, connect, disconnect",
        ),
        (
            &["containers", "builds", "log", "web", "build-id"],
            "unknown containers builds subcommand 'log' \u{2014} did you mean 'logs'?",
            "valid containers builds subcommands: logs",
        ),
        (
            &["durable-objects", "stts", "MyClass"],
            "unknown durable-objects subcommand 'stts' \u{2014} did you mean 'stats'?",
            "valid durable-objects subcommands: list, transfer, rename, delete, stats, instances",
        ),
        (
            &["workflows", "lst", "--worker", "worker"],
            "unknown workflows subcommand 'lst' \u{2014} did you mean 'list'?",
            "valid workflows subcommands: list, upsert, delete, stats, instances",
        ),
        (
            &["secrets-store", "lst"],
            "unknown secrets-store subcommand 'lst' \u{2014} did you mean 'list'?",
            "valid secrets-store subcommands: list, put, delete, publish",
        ),
        (
            &["flagship", "lst"],
            "unknown flagship subcommand 'lst' \u{2014} did you mean 'list'?",
            "valid flagship subcommands: list, get, put, delete, publish",
        ),
        (
            &["versions", "lst", "--worker", "worker"],
            "unknown versions subcommand 'lst' \u{2014} did you mean 'list'?",
            "valid versions subcommands: list",
        ),
        (
            &["hostnames", "ad", "example.com", "--worker", "worker"],
            "unknown hostnames subcommand 'ad' \u{2014} did you mean 'add'?",
            "valid hostnames subcommands: add, rm, ls",
        ),
        (
            &["secret", "pt", "--worker", "worker", "KEY"],
            "unknown secret subcommand 'pt' \u{2014} did you mean 'put'?",
            "valid secret subcommands: put, rm, ls, bulk",
        ),
        (
            &["analytics", "qery", "dataset"],
            "unknown analytics subcommand 'qery' \u{2014} did you mean 'query'?",
            "valid analytics subcommands: query",
        ),
        (
            &["artifact", "verfy", "artifact-dir"],
            "unknown artifact subcommand 'verfy' \u{2014} did you mean 'verify'?",
            "valid artifact subcommands: verify",
        ),
    ];
    for (parts, error, alternatives) in cases {
        let args = parts
            .iter()
            .map(|part| part.to_string())
            .collect::<Vec<_>>();
        let out = run(&args, &[("OF_CONFIG_HOME", Path::new(""))]);
        assert!(
            !out.status.success(),
            "of {} unexpectedly succeeded",
            parts.join(" ")
        );
        let stderr = text(&out.stderr);
        assert!(
            stderr.contains(error),
            "of {} stderr:\n{stderr}",
            parts.join(" ")
        );
        assert!(
            stderr.contains(alternatives),
            "of {} stderr:\n{stderr}",
            parts.join(" ")
        );
    }
}

#[test]
fn end_of_options_passthrough_is_not_rejected_as_an_unknown_flag() {
    let sandbox = Sandbox::new();
    let out = run_with_config(
        &sandbox,
        &[
            "kv".into(),
            "key".into(),
            "get".into(),
            "--namespace".into(),
            "cache".into(),
            "--".into(),
            "--dash-key".into(),
        ],
        b"",
    );
    assert!(!out.status.success(), "an unconfigured plane must fail");
    let stderr = text(&out.stderr);
    assert!(
        !stderr.contains("unknown option") && !stderr.contains("unexpected argument"),
        "`--` passthrough was rejected: {stderr}"
    );
}

#[test]
fn control_plane_worker_commands_accept_name_as_worker_alias() {
    // `plane_worker_name` resolves `--worker` and falls back to `--name`, so
    // strict validation must keep accepting the alias on those commands.
    let cases: &[&[&str]] = &[
        &["status", "--profile", "e2e", "--name", "w"],
        &["logs", "--profile", "e2e", "--name", "w"],
        &["versions", "list", "--profile", "e2e", "--name", "w"],
        &["secret", "ls", "--profile", "e2e", "--name=w"],
        &["hostnames", "ls", "--profile", "e2e", "--name", "w"],
        &["rollback", "--profile", "e2e", "--name", "w", "v1"],
    ];
    for parts in cases {
        let args = parts
            .iter()
            .map(|part| part.to_string())
            .collect::<Vec<_>>();
        let out = run(&args, &[("OF_CONFIG_HOME", Path::new(""))]);
        let stderr = text(&out.stderr);
        assert!(
            !stderr.contains("unknown option") && !stderr.contains("unexpected argument"),
            "of {} rejected the --name alias: {stderr}",
            parts.join(" ")
        );
    }
    // The alias is scoped to worker-target commands; it is not a global flag.
    let args = ["kv", "namespace", "list", "--name", "w"]
        .iter()
        .map(|part| part.to_string())
        .collect::<Vec<_>>();
    let out = run(&args, &[("OF_CONFIG_HOME", Path::new(""))]);
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("unknown option '--name'"));
}

#[test]
fn unknown_options_are_not_misreported_as_subcommand_typos() {
    let args = ["kv", "--wat", "namespace", "list"]
        .iter()
        .map(|part| part.to_string())
        .collect::<Vec<_>>();
    let out = run(&args, &[("OF_CONFIG_HOME", Path::new(""))]);
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("option '--wat' must follow the command path for `of kv`"),
        "{stderr}"
    );
    assert!(!stderr.contains("unknown kv subcommand"), "{stderr}");

    let args = ["kv", "--json=true", "namspace", "list"]
        .iter()
        .map(|part| part.to_string())
        .collect::<Vec<_>>();
    let out = run(&args, &[("OF_CONFIG_HOME", Path::new(""))]);
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("option '--json=true' must follow the command path"),
        "{stderr}"
    );
    assert!(!stderr.contains("unknown kv subcommand"), "{stderr}");

    let args = ["kv", "--profile", "--json", "namspace", "list"]
        .iter()
        .map(|part| part.to_string())
        .collect::<Vec<_>>();
    let out = run(&args, &[("OF_CONFIG_HOME", Path::new(""))]);
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("option '--profile' must follow the command path"),
        "{stderr}"
    );
    assert!(!stderr.contains("unknown kv subcommand"), "{stderr}");

    let args = ["kv", "--profile", "default", "namspace", "list"]
        .iter()
        .map(|part| part.to_string())
        .collect::<Vec<_>>();
    let out = run(&args, &[("OF_CONFIG_HOME", Path::new(""))]);
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("unknown kv subcommand 'namspace'"),
        "{stderr}"
    );
}

#[test]
fn invalid_enum_values_fail_with_the_accepted_set() {
    let sandbox = Sandbox::new();
    let good = sandbox.worker("good", "main.js", "export default {}\n");
    let missing_root = sandbox.path().join("missing-root");
    let cases: Vec<(Vec<String>, &str)> = vec![
        (
            vec![
                "init".into(),
                "--root".into(),
                sandbox.path().join("root").display().to_string(),
                "--mode".into(),
                "bogus".into(),
            ],
            "capnp|stub",
        ),
        (
            vec![
                "build".into(),
                "--format".into(),
                "bogus".into(),
                good.display().to_string(),
            ],
            "openflare-artifact",
        ),
        (
            vec![
                "check".into(),
                "--config-sandbox".into(),
                "bogus".into(),
                good.display().to_string(),
            ],
            "node|worker",
        ),
        (
            vec![
                "deploy".into(),
                "--root".into(),
                sandbox.path().join("root").display().to_string(),
                "--config-sandbox".into(),
                "bogus".into(),
                good.display().to_string(),
            ],
            "node|worker",
        ),
        (
            vec![
                "logs".into(),
                "--root".into(),
                missing_root.display().to_string(),
                "worker".into(),
                "--level".into(),
                "bogus".into(),
            ],
            "debug|info|log|warn|error|platform",
        ),
        (
            vec![
                "wfop".into(),
                "--root".into(),
                missing_root.display().to_string(),
                "--worker".into(),
                "w".into(),
                "--workflow".into(),
                "wf".into(),
                "--op".into(),
                "bogus".into(),
            ],
            "create|get|action|delete|sendEvent",
        ),
        (
            vec![
                "versions".into(),
                "retention".into(),
                "--root".into(),
                missing_root.display().to_string(),
                "--auto".into(),
                "--no-auto".into(),
            ],
            "either --auto or --no-auto",
        ),
    ];
    for (args, accepted) in cases {
        let out = run_with_config(&sandbox, &args, b"");
        assert!(
            !out.status.success(),
            "of {} unexpectedly succeeded",
            args.join(" ")
        );
        let stderr = text(&out.stderr);
        assert!(
            stderr.contains(accepted),
            "of {} did not list accepted values ({accepted}): {stderr}",
            args.join(" ")
        );
    }
}

#[test]
fn verification_commands_exit_non_zero_on_failure() {
    let sandbox = Sandbox::new();
    let bad_worker = sandbox.worker("bad", "missing.js", "");
    let empty_file = sandbox.path().join("empty");
    std::fs::write(&empty_file, b"").expect("empty file");
    let empty_dir = sandbox.path().join("empty-artifact");
    std::fs::create_dir_all(&empty_dir).expect("empty dir");
    let missing_root = sandbox.path().join("missing-root");
    let cases: Vec<Vec<String>> = vec![
        vec!["check".into(), bad_worker.display().to_string()],
        vec![
            "artifact".into(),
            "verify".into(),
            empty_dir.display().to_string(),
        ],
        vec![
            "doctor".into(),
            "--root".into(),
            missing_root.display().to_string(),
        ],
        vec![
            "health".into(),
            "--root".into(),
            missing_root.display().to_string(),
        ],
        vec![
            "probe".into(),
            "--file".into(),
            empty_file.display().to_string(),
        ],
        vec!["whoami".into()],
    ];
    for args in cases {
        let out = run_with_config(&sandbox, &args, b"");
        assert!(
            !out.status.success(),
            "verification command `of {}` unexpectedly succeeded",
            args.join(" ")
        );
    }
}

#[test]
fn unconfigured_plane_commands_print_sign_in_guidance_without_network_probe() {
    let sandbox = Sandbox::new();
    for args in [
        vec!["whoami".into()],
        vec!["whoami".into(), "--profile".into(), "default".into()],
        vec!["logout".into()],
        vec!["kv".into(), "namespace".into(), "list".into()],
        vec!["status".into(), "--worker".into(), "w".into()],
    ] {
        let out = run_with_isolated_plane_env(&sandbox, &args);
        assert!(
            !out.status.success(),
            "of {} unexpectedly succeeded",
            args.join(" ")
        );
        let stderr = text(&out.stderr);
        assert!(
            stderr.contains("not signed in"),
            "of {} did not recognize the unconfigured state: {stderr}",
            args.join(" ")
        );
        assert!(
            stderr.contains("of login --site http://127.0.0.1:8787"),
            "of {} did not print an actionable sign-in hint: {stderr}",
            args.join(" ")
        );
        for noisy in [
            "error sending request",
            "cannot reach the plane",
            "127.0.0.1:9871",
        ] {
            assert!(
                !stderr.contains(noisy),
                "of {} leaked a transport probe detail ({noisy}): {stderr}",
                args.join(" ")
            );
        }
    }

    let profiles = run_with_isolated_plane_env(&sandbox, &["profiles".into()]);
    assert!(profiles.status.success(), "{}", text(&profiles.stderr));
    let output = format!("{}{}", text(&profiles.stdout), text(&profiles.stderr));
    assert!(output.contains("no profiles configured"), "{output}");
    assert!(
        output.contains("of login --site http://127.0.0.1:8787"),
        "{output}"
    );
    assert!(!output.contains("error sending request"), "{output}");
}

#[test]
fn whoami_transport_error_is_short_and_does_not_echo_reqwest_internals() {
    let sandbox = Sandbox::new();
    let path = sandbox.config_home().join("config.json");
    let mut config = PlaneConfig {
        current_profile: Some("default".into()),
        ..PlaneConfig::default()
    };
    config.profiles.insert(
        "default".into(),
        PlaneProfile {
            url: "http://127.0.0.1:1".into(),
            token: "a".repeat(64),
            cell_id: Some("local".into()),
            team_id: Some("local".into()),
        },
    );
    save_config(&path, &config).expect("save profile config");

    let out = run_with_isolated_plane_env(&sandbox, &["whoami".into()]);
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("cannot reach the plane at http://127.0.0.1:1"),
        "{stderr}"
    );
    assert!(!stderr.contains("error sending request"), "{stderr}");
    assert!(!stderr.contains("/api/v1/identity"), "{stderr}");
    assert!(
        stderr.lines().all(|line| line.len() <= 180),
        "transport error should stay one short human line: {stderr:?}"
    );
}

/// Minimal control-plane stand-in that answers every request with one fixed
/// error response, so tests can exercise plane-error formatting.
fn fixed_plane(status: &'static str, body: &'static str) -> String {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let origin = format!("http://{}", listener.local_addr().expect("addr"));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).unwrap_or(0) == 0 || header.trim().is_empty() {
                    break;
                }
            }
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    origin
}

/// Minimal control-plane stand-in for `of doctor`: answers health, identity,
/// and the cells fallback, recording every request line.
fn doctor_plane(identity_status: u16) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let origin = format!("http://{}", listener.local_addr().expect("addr"));
    let hits = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = hits.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).is_err() {
                continue;
            }
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).unwrap_or(0) == 0 || header.trim().is_empty() {
                    break;
                }
            }
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("").split('?').next().unwrap_or("");
            seen.lock().unwrap().push(format!("{method} {path}"));
            let (status, body) = match (method, path) {
                ("GET", "/healthz") => ("200 OK", r#"{"ok":true}"#.to_string()),
                ("GET", "/api/v1/identity") if identity_status == 401 => (
                    "401 Unauthorized",
                    r#"{"error":{"code":"UNAUTHORIZED","message":"invalid token"}}"#.to_string(),
                ),
                ("GET", "/api/v1/identity") if identity_status == 404 => (
                    "404 Not Found",
                    r#"{"error":{"code":"NOT_FOUND","message":"not found"}}"#.to_string(),
                ),
                ("GET", "/api/v1/identity") => (
                    "200 OK",
                    r#"{"login":"admin","authType":"master"}"#.to_string(),
                ),
                ("GET", "/api/v1/cells") => ("200 OK", r#"{"data":{"cells":[]}}"#.to_string()),
                _ => (
                    "404 Not Found",
                    r#"{"error":{"code":"NOT_FOUND","message":"not found"}}"#.to_string(),
                ),
            };
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    (origin, hits)
}

fn save_doctor_profile(sandbox: &Sandbox, url: &str) {
    let path = sandbox.config_home().join("config.json");
    let mut config = PlaneConfig {
        current_profile: Some("default".into()),
        ..PlaneConfig::default()
    };
    config.profiles.insert(
        "default".into(),
        PlaneProfile {
            url: url.into(),
            token: "a".repeat(64),
            cell_id: Some("local".into()),
            team_id: Some("local".into()),
        },
    );
    save_config(&path, &config).expect("save profile config");
}

fn run_doctor(sandbox: &Sandbox, cwd: &Path, args: &[&str]) -> Output {
    Command::new(of())
        .arg("doctor")
        .args(args)
        .current_dir(cwd)
        .env("OF_CONFIG_HOME", sandbox.config_home())
        .env_remove("OF_PROFILE")
        .stdin(Stdio::null())
        .output()
        .expect("run of doctor")
}

#[test]
fn doctor_checks_control_plane_profile_reachability_and_credential() {
    let sandbox = Sandbox::new();
    let work = sandbox.path().join("control-plane-work");
    std::fs::create_dir_all(&work).expect("work dir");
    let (plane, hits) = doctor_plane(200);
    save_doctor_profile(&sandbox, &plane);

    let out = run_doctor(&sandbox, &work, &[]);
    let stdout = text(&out.stdout);
    assert!(
        out.status.success(),
        "stdout={stdout}\nstderr={}",
        text(&out.stderr)
    );
    assert!(stdout.contains("[ok] profile"), "{stdout}");
    assert!(stdout.contains("[ok] plane"), "{stdout}");
    assert!(stdout.contains("[ok] credential"), "{stdout}");
    assert!(stdout.contains("identity 'admin'"), "{stdout}");
    assert!(stdout.contains("master-token"), "{stdout}");
    assert!(!stdout.contains(".of does not exist"), "{stdout}");
    assert!(!stdout.contains("of init"), "{stdout}");
    let seen = hits.lock().unwrap().clone();
    assert!(seen.iter().any(|r| r == "GET /healthz"), "{seen:?}");
    assert!(seen.iter().any(|r| r == "GET /api/v1/identity"), "{seen:?}");

    let json_out = run_doctor(&sandbox, &work, &["--json"]);
    assert!(json_out.status.success(), "{}", text(&json_out.stderr));
    let report: serde_json::Value =
        serde_json::from_slice(&json_out.stdout).expect("doctor stdout is one JSON document");
    assert_eq!(report["ok"], true);
    let checks = report["checks"].as_array().expect("checks");
    let ids: Vec<&str> = checks
        .iter()
        .map(|c| c["id"].as_str().expect("check id"))
        .collect();
    assert_eq!(ids, vec!["profile", "plane", "credential"]);
    assert!(checks.iter().all(|c| c["status"] == "ok"), "{checks:?}");
}

#[test]
fn doctor_falls_back_to_cells_on_a_plane_without_introspection() {
    let sandbox = Sandbox::new();
    let work = sandbox.path().join("old-plane-work");
    std::fs::create_dir_all(&work).expect("work dir");
    let (plane, hits) = doctor_plane(404);
    save_doctor_profile(&sandbox, &plane);

    let out = run_doctor(&sandbox, &work, &[]);
    let stdout = text(&out.stdout);
    assert!(
        out.status.success(),
        "stdout={stdout}\nstderr={}",
        text(&out.stderr)
    );
    assert!(stdout.contains("[ok] credential"), "{stdout}");
    assert!(stdout.contains("no introspection endpoint"), "{stdout}");
    assert!(stdout.contains("opaque"), "{stdout}");
    let seen = hits.lock().unwrap().clone();
    assert!(seen.iter().any(|r| r == "GET /api/v1/cells"), "{seen:?}");
}

#[test]
fn doctor_reports_unreachable_plane_without_failing_non_strict_run() {
    let sandbox = Sandbox::new();
    let work = sandbox.path().join("unreachable-plane-work");
    std::fs::create_dir_all(&work).expect("work dir");
    save_doctor_profile(&sandbox, "http://127.0.0.1:1");

    let out = run_doctor(&sandbox, &work, &[]);
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    assert!(stdout.contains("[action] plane"), "{stdout}");
    assert!(
        stdout.contains("cannot reach the plane at http://127.0.0.1:1"),
        "{stdout}"
    );
    assert!(stdout.contains("[action] credential"), "{stdout}");
    assert!(!stdout.contains(".of does not exist"), "{stdout}");
}

#[test]
fn doctor_without_profile_prints_sign_in_guidance() {
    let sandbox = Sandbox::new();
    let work = sandbox.path().join("unconfigured-work");
    std::fs::create_dir_all(&work).expect("work dir");

    let out = run_doctor(&sandbox, &work, &[]);
    let stdout = text(&out.stdout);
    assert!(
        out.status.success(),
        "action status must not fail without --strict: {stdout}"
    );
    assert!(stdout.contains("[action] profile"), "{stdout}");
    assert!(stdout.contains("not signed in"), "{stdout}");
    assert!(
        stdout.contains("of login --site http://127.0.0.1:8787"),
        "{stdout}"
    );
    assert!(!stdout.contains(".of does not exist"), "{stdout}");
    assert!(!stdout.contains("of init"), "{stdout}");

    let strict = run_doctor(&sandbox, &work, &["--strict"]);
    assert!(
        !strict.status.success(),
        "--strict must fail on action status"
    );
    assert!(text(&strict.stdout).contains("not signed in"));

    let json_out = run_doctor(&sandbox, &work, &["--json"]);
    assert!(json_out.status.success(), "{}", text(&json_out.stderr));
    let report: serde_json::Value =
        serde_json::from_slice(&json_out.stdout).expect("doctor stdout is one JSON document");
    assert_eq!(report["ok"], true);
    let checks = report["checks"].as_array().expect("checks");
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0]["id"], "profile");
    assert_eq!(checks[0]["status"], "action");
}

#[test]
fn doctor_standalone_root_requires_present_or_explicit_root() {
    let sandbox = Sandbox::new();
    let work = sandbox.path().join("standalone-work");
    std::fs::create_dir_all(&work).expect("work dir");

    let missing = run_doctor(&sandbox, &work, &["--root", ".of"]);
    let stdout = text(&missing.stdout);
    assert!(!missing.status.success(), "{stdout}");
    assert!(stdout.contains("[fail] root"), "{stdout}");
    assert!(stdout.contains(".of does not exist"), "{stdout}");
    assert!(stdout.contains("of init"), "{stdout}");
    assert!(!stdout.contains("profile"), "{stdout}");

    let root = work.join(".of");
    OfLocal::init(
        &root,
        &InitParams {
            cell_id: "local".into(),
            tenant_id: "local".into(),
            facade_manifest: None,
            facade_dist_root: None,
            max_versions_per_worker: None,
        },
    )
    .expect("init root");
    let present = run_doctor(&sandbox, &work, &[]);
    let stdout = text(&present.stdout);
    assert!(
        present.status.success(),
        "stdout={stdout}\nstderr={}",
        text(&present.stderr)
    );
    assert!(stdout.contains("[ok] root"), "{stdout}");
    assert!(!stdout.contains("[ok] profile"), "{stdout}");
}

#[test]
fn doctor_reports_untrusted_profile_permissions_without_network_probe() {
    use std::os::unix::fs::PermissionsExt;
    let sandbox = Sandbox::new();
    let work = sandbox.path().join("bad-mode-work");
    std::fs::create_dir_all(&work).expect("work dir");
    let (plane, hits) = doctor_plane(200);
    save_doctor_profile(&sandbox, &plane);
    let config = sandbox.config_home().join("config.json");
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o644)).expect("chmod");

    let out = run_doctor(&sandbox, &work, &[]);
    let stdout = text(&out.stdout);
    assert!(!out.status.success(), "{stdout}");
    assert!(stdout.contains("[fail] profile"), "{stdout}");
    assert!(stdout.contains("chmod 600"), "{stdout}");
    assert!(!stdout.contains(".of does not exist"), "{stdout}");
    assert!(
        hits.lock().unwrap().is_empty(),
        "doctor must not send a credential to an untrusted config file"
    );
}

#[test]
fn doctor_reports_rejected_control_plane_credential() {
    let sandbox = Sandbox::new();
    let work = sandbox.path().join("rejected-cred-work");
    std::fs::create_dir_all(&work).expect("work dir");
    let (plane, _) = doctor_plane(401);
    save_doctor_profile(&sandbox, &plane);

    let out = run_doctor(&sandbox, &work, &[]);
    let stdout = text(&out.stdout);
    assert!(!out.status.success(), "{stdout}");
    assert!(stdout.contains("[ok] plane"), "{stdout}");
    assert!(stdout.contains("[fail] credential"), "{stdout}");
    assert!(stdout.contains("rejected"), "{stdout}");
    assert!(!stdout.contains("[ok] credential"), "{stdout}");
    assert!(!stdout.contains(".of does not exist"), "{stdout}");
}

#[test]
fn check_and_build_describe_distinct_validation_and_artifact_outcomes() {
    let sandbox = Sandbox::new();
    let worker = sandbox.worker("clarity", "main.js", "export default {}\n");
    let entries = || {
        let mut names = std::fs::read_dir(&worker)
            .expect("read worker dir")
            .map(|entry| entry.expect("entry").file_name())
            .collect::<Vec<_>>();
        names.sort();
        names
    };
    let before = entries();
    let direct =
        of_local::check::check_worker(&worker, &of_local::worker_pkg::DeployOverrides::default())
            .expect("direct check report");

    let check =
        run_with_isolated_plane_env(&sandbox, &["check".into(), worker.display().to_string()]);
    assert!(check.status.success(), "{}", text(&check.stderr));
    let check_stdout = text(&check.stdout);
    assert!(
        check_stdout.contains("clarity validation passed (1 file)"),
        "{check_stdout}"
    );
    assert!(
        check_stdout.contains("artifact: none (validation-only; no artifact file written)"),
        "{check_stdout}"
    );
    assert!(!check_stdout.contains("in-memory bundle"), "{check_stdout}");

    let build =
        run_with_isolated_plane_env(&sandbox, &["build".into(), worker.display().to_string()]);
    assert!(build.status.success(), "{}", text(&build.stderr));
    let build_stdout = text(&build.stdout);
    assert!(
        build_stdout.contains("clarity build passed (1 file)"),
        "{build_stdout}"
    );
    assert!(build_stdout.contains("bundle digest"), "{build_stdout}");
    assert!(build_stdout.contains("in-memory only"), "{build_stdout}");
    assert!(
        build_stdout.contains("no artifact file written"),
        "{build_stdout}"
    );
    let marker = "artifact: bundle digest ";
    let digest_start = build_stdout
        .find(marker)
        .map(|index| index + marker.len())
        .expect("bundle digest marker");
    let digest = &build_stdout[digest_start..digest_start + 64];
    assert!(
        digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "bundle digest is not lowercase hex sha256: {digest}"
    );
    assert_eq!(digest, direct.bundle_digest.as_str(), "{build_stdout}");
    assert!(
        build_stdout.contains(&format!("({} bytes)", direct.bundle_bytes)),
        "{build_stdout}"
    );
    assert_ne!(check_stdout, build_stdout);
    assert_eq!(before, entries(), "plain build wrote into the project tree");

    for (command, mode, location) in [("check", "check", "none"), ("build", "build", "memory")] {
        let out = run_with_isolated_plane_env(
            &sandbox,
            &[
                command.into(),
                "--json".into(),
                worker.display().to_string(),
            ],
        );
        assert!(out.status.success(), "{}", text(&out.stderr));
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON report");
        assert_eq!(json["mode"], mode);
        assert_eq!(json["artifactWritten"], false);
        assert_eq!(json["artifactLocation"], location);
        assert_eq!(
            json["bundleDigest"].as_str(),
            Some(direct.bundle_digest.as_str())
        );
        assert_eq!(json["bundleBytes"].as_u64(), Some(direct.bundle_bytes));
    }
}

#[test]
fn json_mode_writes_one_json_document_to_stdout() {
    let sandbox = Sandbox::new();
    let missing_root = sandbox.path().join("missing-root");
    let doctor = run_with_config(
        &sandbox,
        &[
            "doctor".into(),
            "--root".into(),
            missing_root.display().to_string(),
            "--json".into(),
        ],
        b"",
    );
    assert!(!doctor.status.success());
    let report: serde_json::Value =
        serde_json::from_slice(&doctor.stdout).expect("doctor stdout is one JSON document");
    assert!(report.get("checks").is_some());
    let error: serde_json::Value =
        serde_json::from_slice(&doctor.stderr).expect("doctor stderr is one JSON error");
    assert_eq!(error["error"]["code"], "CLI_ERROR", "{error}");
    assert!(
        error["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("one or more checks failed")),
        "{error}"
    );

    let root = sandbox.path().join("root");
    OfLocal::init(
        &root,
        &InitParams {
            cell_id: "local".into(),
            tenant_id: "local".into(),
            facade_manifest: None,
            facade_dist_root: None,
            max_versions_per_worker: None,
        },
    )
    .expect("init root");
    for args in [
        vec![
            "versions".into(),
            "prune".into(),
            "--root".into(),
            root.display().to_string(),
            "--dry-run".into(),
        ],
        vec!["status".into(), "--root".into(), root.display().to_string()],
        vec!["key".into(), "--root".into(), root.display().to_string()],
    ] {
        let out = run_with_config(&sandbox, &args, b"");
        assert!(out.status.success(), "{}", text(&out.stderr));
        let stdout = text(&out.stdout);
        serde_json::from_str::<serde_json::Value>(&stdout).unwrap_or_else(|e| {
            panic!(
                "of {} stdout is not one JSON document: {e}\n{stdout}",
                args.join(" ")
            )
        });
    }
}

/// #438: standalone `of delete --root ... --worker <name>` is the
/// purge path after a worker rename: it prints the plane-shaped
/// `{"deleted":true,...}` document, stops serving the worker, and
/// publishes a tombstone for the DO key it served. A repeat delete
/// fails closed.
#[test]
fn standalone_delete_removes_worker_and_publishes_tombstone() {
    let sandbox = Sandbox::new();
    let root = sandbox.path().join("root");
    OfLocal::init(
        &root,
        &InitParams {
            cell_id: "local".into(),
            tenant_id: "local".into(),
            facade_manifest: None,
            facade_dist_root: None,
            max_versions_per_worker: None,
        },
    )
    .expect("init root");
    let dir = sandbox.path().join("do-worker");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("main.js"), "export default {}\n").unwrap();
    std::fs::write(
        dir.join("wrangler.toml"),
        "name = \"do-worker\"\nmain = \"main.js\"\ncompatibility_date = \"2025-01-01\"\n\
         [durable_objects]\nbindings = [{name=\"C\", class_name=\"Counter\"}]\n\
         [[migrations]]\ntag = \"v1\"\nnew_sqlite_classes = [\"Counter\"]\n",
    )
    .unwrap();
    let local = OfLocal::open(&root).expect("open root");
    local
        .deploy(&dir, &of_local::DeployOverrides::default())
        .expect("deploy do-worker");
    let payload = || -> serde_json::Value {
        let raw = std::fs::read(root.join("desired").join("envelope.json")).unwrap();
        serde_json::from_slice::<serde_json::Value>(&raw).unwrap()["payload"].clone()
    };
    let p1 = payload();
    let k_a = p1["tenants"][0]["workers"][0]["durableObjectClasses"][0]["uniqueKey"]
        .as_str()
        .unwrap()
        .to_string();

    let out = run_with_config(
        &sandbox,
        &[
            "delete".into(),
            "--root".into(),
            root.display().to_string(),
            "--worker".into(),
            "do-worker".into(),
            "--yes".into(),
        ],
        b"",
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("delete stdout is one JSON document");
    assert_eq!(report["deleted"], true);
    assert_eq!(report["worker"], "do-worker");

    let p2 = payload();
    assert!(
        p2["tenants"][0]["workers"].as_array().unwrap().is_empty(),
        "deleted worker no longer served"
    );
    let deletions = p2["deletions"].as_array().expect("tombstone published");
    assert_eq!(deletions.len(), 1, "exactly the served class key");
    assert_eq!(deletions[0]["classKey"], k_a);
    assert_eq!(deletions[0]["revision"], p2["revision"]);

    // Repeating the delete fails closed (unknown worker now).
    let again = run_with_config(
        &sandbox,
        &[
            "delete".into(),
            "--root".into(),
            root.display().to_string(),
            "--worker".into(),
            "do-worker".into(),
            "--yes".into(),
        ],
        b"",
    );
    assert!(!again.status.success(), "repeat delete must fail");
}

#[test]
fn control_plane_error_text_is_sanitized_before_reaching_the_terminal() {
    use std::io::{BufRead, BufReader, Write};

    let sandbox = Sandbox::new();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let plane = format!("http://{}", listener.local_addr().expect("addr"));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).is_err() {
                continue;
            }
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).unwrap_or(0) == 0 || header.trim().is_empty() {
                    break;
                }
            }
            // The JSON escapes decode to real ESC, BEL and C1 CSI bytes.
            let body = concat!(
                r#"{"error":{"code":"BOOM"#,
                "\\u001b]0;owned\\u0007",
                r#"","message":"upstream said "#,
                "\\u001b[2J\\u009b31m",
                r#" no"}}"#
            );
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 500 Internal Server Error\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });

    let path = sandbox.config_home().join("config.json");
    let mut config = PlaneConfig {
        current_profile: Some("default".into()),
        ..PlaneConfig::default()
    };
    config.profiles.insert(
        "default".into(),
        PlaneProfile {
            url: plane,
            token: "a".repeat(64),
            cell_id: Some("local".into()),
            team_id: Some("local".into()),
        },
    );
    save_config(&path, &config).expect("save profile config");

    let out = run_with_config(
        &sandbox,
        &["status".into(), "--worker".into(), "evil".into()],
        b"",
    );
    assert!(!out.status.success(), "a 500 must fail the command");
    let stderr = text(&out.stderr);
    assert!(stderr.contains("plane API HTTP 500"), "{stderr:?}");
    assert!(stderr.contains("\\u{1b}"), "{stderr:?}");
    for stream in [&stderr, &text(&out.stdout)] {
        assert!(
            !stream
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t'),
            "terminal received a raw control character: {stream:?}"
        );
    }
}

#[test]
fn credentials_resolve_to_the_selected_profile_for_the_whole_invocation() {
    let sandbox = Sandbox::new();
    let config_home = sandbox.config_home();
    let path = config_home.join("config.json");
    let mut config = PlaneConfig {
        current_profile: Some("alpha".into()),
        ..PlaneConfig::default()
    };
    for (name, port) in [("alpha", 1u16), ("beta", 2)] {
        config.profiles.insert(
            name.into(),
            PlaneProfile {
                url: format!("http://127.0.0.1:{port}"),
                token: format!("{name:0<32}"),
                cell_id: Some("local".into()),
                team_id: Some("local".into()),
            },
        );
    }
    save_config(&path, &config).expect("save profile config");
    for (extra, expected, unexpected) in [
        (vec!["--profile", "beta"], "127.0.0.1:2", "127.0.0.1:1"),
        (vec![], "127.0.0.1:1", "127.0.0.1:2"),
    ] {
        let mut args = vec!["whoami".to_string()];
        args.extend(extra.into_iter().map(str::to_string));
        let out = run_with_config(&sandbox, &args, b"");
        assert!(
            !out.status.success(),
            "whoami should not reach a closed port"
        );
        let stderr = text(&out.stderr);
        assert!(
            stderr.contains(expected) && !stderr.contains(unexpected),
            "of {} selected the wrong profile: {stderr}",
            args.join(" ")
        );
    }
}

#[test]
fn destructive_json_without_yes_is_a_structured_error() {
    let sandbox = Sandbox::new();
    let out = run_with_config(
        &sandbox,
        &[
            "kv".into(),
            "namespace".into(),
            "delete".into(),
            "name".into(),
            "--json".into(),
        ],
        b"",
    );
    assert!(!out.status.success());
    assert!(out.stdout.is_empty(), "{}", text(&out.stdout));
    let error: serde_json::Value =
        serde_json::from_slice(&out.stderr).expect("structured error on stderr");
    assert_eq!(error["error"]["code"], "CLI_ERROR", "{error}");
    assert!(
        error["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("--yes")),
        "{error}"
    );
}

#[test]
fn destructive_commands_require_explicit_confirmation() {
    let sandbox = Sandbox::new();
    let catalog = catalog_json(&sandbox);
    let commands: Vec<String> = catalog["commands"]
        .as_array()
        .expect("commands")
        .iter()
        .filter(|command| command["destructive"] == true)
        .map(|command| command["command"].as_str().expect("command").to_string())
        .collect();
    assert!(
        commands.len() >= 20,
        "destructive catalog shrank unexpectedly"
    );
    for command in &commands {
        let spec = catalog["commands"]
            .as_array()
            .expect("commands")
            .iter()
            .find(|entry| entry["command"] == command.as_str())
            .expect("entry");
        assert!(
            spec["flags"]
                .as_array()
                .expect("flags")
                .iter()
                .any(|flag| flag["name"] == "--yes"),
            "{command} does not advertise --yes"
        );

        let args: Vec<String> = command.split_whitespace().map(str::to_string).collect();
        let out = run_with_config(&sandbox, &args, b"");
        assert!(
            !out.status.success(),
            "destructive command `of {command}` succeeded without --yes"
        );
        let stderr = text(&out.stderr);
        assert!(
            stderr.contains("--yes") && stderr.contains(command),
            "`of {command}` did not fail with a --yes hint: {stderr}"
        );
    }

    let out = run_with_config(
        &sandbox,
        &[
            "kv".into(),
            "namespace".into(),
            "rm".into(),
            "n".into(),
            "--profile".into(),
            "missing".into(),
        ],
        b"",
    );
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("is destructive; pass --yes"),
        "an alias of a destructive command bypassed confirmation: {}",
        text(&out.stderr)
    );

    let bypass: Vec<Vec<String>> = vec![
        vec![
            "delete".into(),
            "--profile".into(),
            "missing".into(),
            "--worker".into(),
            "w".into(),
            "--yes".into(),
        ],
        vec![
            "kv".into(),
            "namespace".into(),
            "delete".into(),
            "n".into(),
            "--profile".into(),
            "missing".into(),
            "--yes".into(),
        ],
        vec![
            "versions".into(),
            "prune".into(),
            "--root".into(),
            sandbox.path().join("missing-root").display().to_string(),
            "--yes".into(),
        ],
        vec![
            "secret".into(),
            "rm".into(),
            "--root".into(),
            sandbox.path().join("missing-root").display().to_string(),
            "ref".into(),
            "--yes".into(),
        ],
        vec![
            "d1".into(),
            "time-travel".into(),
            "db".into(),
            "--at".into(),
            "1".into(),
            "--yes".into(),
        ],
    ];
    for args in bypass {
        let out = run_with_config(&sandbox, &args, b"");
        assert!(
            !out.status.success(),
            "of {} should fail after confirmation",
            args.join(" ")
        );
        assert!(
            !text(&out.stderr).contains("is destructive; pass --yes"),
            "of {} was still blocked after --yes: {}",
            args.join(" "),
            text(&out.stderr)
        );
    }

    for args in [
        vec![
            "versions".into(),
            "prune".into(),
            "--root".into(),
            sandbox.path().join("missing-root").display().to_string(),
            "--dry-run".into(),
        ],
        vec![
            "d1".into(),
            "time-travel".into(),
            "db".into(),
            "--at".into(),
            "1".into(),
            "--dry-run".into(),
        ],
    ] {
        let out = run_with_config(&sandbox, &args, b"");
        assert!(
            !text(&out.stderr).contains("is destructive; pass --yes"),
            "dry-run `of {}` must not require --yes: {}",
            args.join(" "),
            text(&out.stderr)
        );
    }

    let out = run_with_config(
        &sandbox,
        &[
            "status".into(),
            "--root".into(),
            sandbox.path().join("missing-root").display().to_string(),
            "--yes".into(),
        ],
        b"",
    );
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("--yes only applies to destructive commands"));

    let out = run_with_config(
        &sandbox,
        &[
            "secret".into(),
            "rm".into(),
            "--root".into(),
            sandbox.path().join("missing-root").display().to_string(),
            "--".into(),
            "--yes".into(),
        ],
        b"",
    );
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("is destructive; pass --yes"),
        "a --yes operand after `--` must not confirm deletion: {}",
        text(&out.stderr)
    );
}

/// Minimal plane stand-in: answers every request with 503 and records the
/// request lines, so `of login --browser` stops at the health preflight
/// (before any browser opens) and the test can see which origin it probed.
fn unhealthy_plane() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let origin = format!("http://{}", listener.local_addr().expect("addr"));
    let hits = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = hits.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut line = String::new();
            let _ = BufReader::new(&stream).read_line(&mut line);
            seen.lock().unwrap().push(line.trim().to_string());
            let _ = stream.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            );
        }
    });
    (origin, hits)
}

fn browser_login(sandbox: &Sandbox, args: &[&str]) -> Output {
    let mut command = Command::new(of());
    command
        .arg("login")
        .arg("--browser")
        .args(args)
        .stdin(Stdio::null())
        .env("OF_CONFIG_HOME", sandbox.config_home())
        .env_remove("OF_PLANE_URL")
        .env_remove("OF_CONSOLE_URL");
    command.output().expect("run of login")
}

#[test]
fn browser_login_defaults_the_plane_to_the_console_origin() {
    let sandbox = Sandbox::new();
    let (console, hits) = unhealthy_plane();
    let output = browser_login(&sandbox, &["--console-url", &console]);
    let stderr = text(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains(&format!("Plane API: {console} (from console origin)")),
        "{stderr}"
    );
    assert!(stderr.contains(&format!("plane at {console}")), "{stderr}");
    assert!(
        hits.lock()
            .unwrap()
            .iter()
            .any(|l| l.starts_with("GET /healthz ")),
        "preflight did not reach the console origin: {:?}",
        hits.lock().unwrap()
    );
}

#[test]
fn browser_login_explicit_url_beats_the_console_origin() {
    let sandbox = Sandbox::new();
    let (console, console_hits) = unhealthy_plane();
    let (plane, plane_hits) = unhealthy_plane();
    let output = browser_login(&sandbox, &["--console-url", &console, "--url", &plane]);
    let stderr = text(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains(&format!("Plane API: {plane} (from --url)")),
        "{stderr}"
    );
    assert!(
        plane_hits
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.starts_with("GET /healthz ")),
        "{stderr}"
    );
    assert!(
        console_hits.lock().unwrap().is_empty(),
        "console origin was probed despite --url"
    );
}

/// Plane stand-in for `of deploy` against a worker that already exists.
/// The worker lookup succeeds, and a create POST gets the real plane's
/// answer for a duplicate (409 OF_WORKER_CONFLICT); everything else is a
/// minimal success. Records `METHOD path` for every request.
fn existing_worker_plane(
    worker: &'static str,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let origin = format!("http://{}", listener.local_addr().expect("addr"));
    let hits = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = hits.clone();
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
                if let Some((k, v)) = header.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; content_length];
            let _ = reader.read_exact(&mut body);
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts
                .next()
                .unwrap_or("")
                .split('?')
                .next()
                .unwrap_or("")
                .to_string();
            seen.lock().unwrap().push(format!("{method} {path}"));
            let worker_path = format!("/api/v1/cells/local/teams/default/workers/{worker}");
            let (status, payload) = if method == "GET" && path == worker_path {
                (
                    "200 OK",
                    format!(
                        r#"{{"data":{{"worker":{{"name":"{worker}","status":"ACTIVE","activeVersionId":null}},"hostnames":[],"versions":[]}}}}"#
                    ),
                )
            } else if method == "POST" && path == "/api/v1/cells/local/workers" {
                (
                    "409 Conflict",
                    r#"{"error":{"code":"OF_WORKER_CONFLICT","message":"Worker already exists"}}"#
                        .to_string(),
                )
            } else if path.ends_with("/deploy-source") {
                (
                    "200 OK",
                    r#"{"data":{"version":{"versionId":"v-redeploy"},"activated":true,"revision":2}}"#
                        .to_string(),
                )
            } else {
                ("200 OK", r#"{"data":{}}"#.to_string())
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
    (origin, hits)
}

#[test]
fn plane_deploy_redeploys_an_existing_worker_without_recreating_it() {
    let sandbox = Sandbox::new();
    let dir = sandbox.worker(
        "redeploy-me",
        "index.js",
        "export default { fetch() { return new Response('ok') } }\n",
    );
    let token = sandbox.path().join("token");
    std::fs::write(&token, "a".repeat(64)).expect("token");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    let (plane, hits) = existing_worker_plane("redeploy-me");
    let output = Command::new(of())
        .arg("deploy")
        .args(["--site", &plane, "--cell", "local", "--team", "default"])
        .arg("--token-file")
        .arg(&token)
        .arg(&dir)
        .stdin(Stdio::null())
        .env("OF_CONFIG_HOME", sandbox.config_home())
        .env_remove("OF_PROFILE")
        .env_remove("OF_PLANE_URL")
        .output()
        .expect("run of deploy");
    let stderr = text(&output.stderr);
    let requests = hits.lock().unwrap().clone();
    assert!(
        output.status.success(),
        "redeploy failed: {stderr}\nrequests: {requests:?}"
    );
    assert!(
        !requests
            .iter()
            .any(|r| r == "POST /api/v1/cells/local/workers"),
        "redeploy tried to create the existing worker: {requests:?}"
    );
    assert!(
        requests.iter().any(
            |r| r == "POST /api/v1/cells/local/teams/default/workers/redeploy-me/deploy-source"
        ),
        "redeploy never uploaded a version: {requests:?}"
    );
}

#[derive(Default)]
struct K2DeployPlaneState {
    worker_exists: bool,
    active_version_id: Option<String>,
    versions: Vec<serde_json::Value>,
    deploy_bodies: Vec<serde_json::Value>,
    worker_creates: usize,
}

type SharedK2DeployPlane = std::sync::Arc<std::sync::Mutex<K2DeployPlaneState>>;

const K2_STREAM_NAME: &str = "verify-events";
const K2_STREAM_ID: &str = "dddddddddddddddddddddddddddddddd";

/// Stateful plane stand-in for a K2-bound worker deployment. The mock keeps
/// the active version across two separate CLI invocations, records every
/// deploy-source body, and answers 409 for a duplicate worker create just as
/// the real plane does.
fn k2_deploy_plane(worker: &'static str) -> (String, SharedK2DeployPlane) {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let origin = format!("http://{}", listener.local_addr().expect("addr"));
    let state: SharedK2DeployPlane =
        std::sync::Arc::new(std::sync::Mutex::new(K2DeployPlaneState::default()));
    let server_state = state.clone();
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
            let method = parts.next().unwrap_or("").to_string();
            let target = parts.next().unwrap_or("").to_string();
            let path = target.split('?').next().unwrap_or("").to_string();
            let body_json: serde_json::Value =
                serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
            let worker_path = format!("/api/v1/cells/local/teams/local/workers/{worker}");
            let workflows_path = format!("{worker_path}/workflows");
            let deploy_path = format!("{worker_path}/deploy-source");
            let binding_path = format!("/api/v1/cells/local/k2/streams/{K2_STREAM_ID}/binding");
            let bad_target = || {
                (
                    "400 Bad Request".to_string(),
                    r#"{"error":{"code":"BAD_REQUEST","message":"unexpected query"}}"#.to_string(),
                )
            };
            let (status, payload) = if method == "GET" && path == "/api/v1/cells/local/k2/streams" {
                if target == "/api/v1/cells/local/k2/streams?teamId=local" {
                    (
                        "200 OK".to_string(),
                        serde_json::json!({
                            "data": {"streams": [{
                                "stream_id": K2_STREAM_ID,
                                "name": K2_STREAM_NAME,
                            }]}
                        })
                        .to_string(),
                    )
                } else {
                    bad_target()
                }
            } else if method == "GET" && path == binding_path {
                (
                    "200 OK".to_string(),
                    serde_json::json!({
                        "data": {"binding": {
                            "type": "K2",
                            "resourceId": K2_STREAM_ID,
                            "permissionRead": true,
                            "permissionWrite": true,
                        }}
                    })
                    .to_string(),
                )
            } else if method == "GET" && path == worker_path {
                let state = server_state.lock().unwrap();
                if state.worker_exists {
                    (
                        "200 OK".to_string(),
                        serde_json::json!({
                            "data": {
                                "worker": {
                                    "name": worker,
                                    "status": "ACTIVE",
                                    "activeVersionId": state.active_version_id,
                                },
                                "versions": state.versions,
                                "hostnames": [],
                            }
                        })
                        .to_string(),
                    )
                } else {
                    (
                        "404 Not Found".to_string(),
                        r#"{"error":{"code":"NOT_FOUND","message":"not found"}}"#.to_string(),
                    )
                }
            } else if method == "GET" && path == workflows_path {
                (
                    "200 OK".to_string(),
                    r#"{"data":{"workflows":[]}}"#.to_string(),
                )
            } else if method == "POST" && path == "/api/v1/cells/local/workers" {
                let mut state = server_state.lock().unwrap();
                if state.worker_exists {
                    (
                        "409 Conflict".to_string(),
                        r#"{"error":{"code":"OF_WORKER_CONFLICT","message":"Worker already exists"}}"#
                            .to_string(),
                    )
                } else {
                    state.worker_exists = true;
                    state.worker_creates += 1;
                    (
                        "201 Created".to_string(),
                        serde_json::json!({
                            "data": {"worker": {"name": body_json["name"], "status": "ACTIVE"}}
                        })
                        .to_string(),
                    )
                }
            } else if method == "POST" && path == deploy_path {
                match body_json["versionId"].as_str() {
                    Some(version_id) => {
                        let revision = {
                            let mut state = server_state.lock().unwrap();
                            state.deploy_bodies.push(body_json.clone());
                            state.versions.push(body_json.clone());
                            state.active_version_id = Some(version_id.to_string());
                            state.versions.len()
                        };
                        (
                            "200 OK".to_string(),
                            serde_json::json!({
                                "data": {
                                    "version": {"versionId": version_id},
                                    "activated": true,
                                    "revision": revision,
                                }
                            })
                            .to_string(),
                        )
                    }
                    None => (
                        "400 Bad Request".to_string(),
                        r#"{"error":{"code":"BAD_REQUEST","message":"missing versionId"}}"#
                            .to_string(),
                    ),
                }
            } else {
                (
                    "404 Not Found".to_string(),
                    r#"{"error":{"code":"NOT_FOUND","message":"not found"}}"#.to_string(),
                )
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
    (origin, state)
}

fn write_cli_token(sandbox: &Sandbox) -> PathBuf {
    let token = sandbox.path().join("token");
    std::fs::write(&token, "a".repeat(64)).expect("token");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    token
}

fn write_k2_cli_worker(sandbox: &Sandbox) -> PathBuf {
    let dir = sandbox.path().join("k2-update");
    std::fs::create_dir_all(&dir).expect("worker dir");
    std::fs::write(
        dir.join("wrangler.toml"),
        format!(
            "name = \"k2-update\"\nmain = \"main.js\"\ncompatibility_date = \"2025-01-01\"\nno_bundle = true\n\n[[k2]]\nbinding = \"EVENTS\"\nstream = \"{K2_STREAM_NAME}\"\n"
        ),
    )
    .expect("wrangler.toml");
    std::fs::write(dir.join("main.js"), "export default {}\n").expect("main module");
    dir
}

fn run_plane_deploy(sandbox: &Sandbox, plane: &str, token: &Path, dir: &Path) -> Output {
    Command::new(of())
        .arg("deploy")
        .args(["--site", plane, "--cell", "local", "--team", "local"])
        .arg("--token-file")
        .arg(token)
        .arg(dir)
        .stdin(Stdio::null())
        .env("OF_CONFIG_HOME", sandbox.config_home())
        .env_remove("OF_PROFILE")
        .env_remove("OF_PLANE_URL")
        .output()
        .expect("run of deploy")
}

/// #1115 regression: a second CLI deploy of a K2-bound worker must update the
/// existing worker and resolve the configured stream name to the same stream.
#[test]
fn plane_deploy_redeploys_k2_binding_without_recreating_worker() {
    let sandbox = Sandbox::new();
    let dir = write_k2_cli_worker(&sandbox);
    let token = write_cli_token(&sandbox);
    let (plane, state) = k2_deploy_plane("k2-update");

    let first = run_plane_deploy(&sandbox, &plane, &token, &dir);
    assert!(first.status.success(), "{}", text(&first.stderr));
    std::fs::write(
        dir.join("main.js"),
        "export default { async fetch() { return new Response('v2') } }\n",
    )
    .expect("edit main module");
    let second = run_plane_deploy(&sandbox, &plane, &token, &dir);
    assert!(second.status.success(), "{}", text(&second.stderr));

    let state = state.lock().unwrap();
    assert_eq!(
        state.worker_creates, 1,
        "update must not recreate the worker"
    );
    assert_eq!(
        state.deploy_bodies.len(),
        2,
        "both deploys must reach deploy-source"
    );
    let expected_binding = serde_json::json!({
        "name": "EVENTS",
        "type": "K2",
        "resourceId": K2_STREAM_ID,
        "permissionRead": true,
        "permissionWrite": true,
    });
    for body in &state.deploy_bodies {
        assert_eq!(
            body["bindings"],
            serde_json::json!([expected_binding.clone()]),
            "deploy-source must carry the resolved K2 stream binding"
        );
    }
    assert_ne!(
        state.deploy_bodies[0]["versionId"], state.deploy_bodies[1]["versionId"],
        "the edit must activate a fresh version"
    );
    assert_eq!(
        state.active_version_id.as_deref(),
        state.deploy_bodies[1]["versionId"].as_str()
    );
}

/// The K2 allowlist addition must not weaken the existing-worker safety gate
/// for binding types or version-scoped features this CLI cannot reproduce.
#[test]
fn plane_deploy_still_refuses_irreproducible_active_version_features() {
    let sandbox = Sandbox::new();
    let dir = write_k2_cli_worker(&sandbox);
    let token = write_cli_token(&sandbox);
    let (plane, state) = k2_deploy_plane("k2-update");

    for version in [
        serde_json::json!({
            "versionId": "v-existing",
            "bindings": [{"name": "MYSTERY", "type": "FUTURE_BINDING"}],
        }),
        serde_json::json!({
            "versionId": "v-existing",
            "bindings": [],
            "cache": {"enabled": true},
        }),
    ] {
        {
            let mut state = state.lock().unwrap();
            state.worker_exists = true;
            state.active_version_id = Some("v-existing".into());
            state.versions.clear();
            state.versions.push(version);
        }
        let output = run_plane_deploy(&sandbox, &plane, &token, &dir);
        let stderr = text(&output.stderr);
        assert!(!output.status.success(), "{stderr}");
        assert!(
            stderr.contains("control-plane features this CLI cannot reproduce"),
            "{stderr}"
        );
    }

    let state = state.lock().unwrap();
    assert_eq!(state.worker_creates, 0);
    assert!(
        state.deploy_bodies.is_empty(),
        "a refused deploy must not reach deploy-source"
    );
}

/// Plane stand-in for deploy validation ordering: lists are empty and the
/// KV create endpoint works, so a write would be visible if ordering regressed.
fn deploy_validation_plane() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let origin = format!("http://{}", listener.local_addr().expect("addr"));
    let hits = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = hits.clone();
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
                if let Some((k, v)) = header.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; content_length];
            let _ = reader.read_exact(&mut body);
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts
                .next()
                .unwrap_or("")
                .split('?')
                .next()
                .unwrap_or("")
                .to_string();
            seen.lock().unwrap().push(format!("{method} {path}"));
            let (status, payload) = match (method.as_str(), path.as_str()) {
                ("GET", "/api/v1/cells/local/kv/namespaces") => {
                    ("200 OK", r#"{"data":{"namespaces":[]}}"#.to_string())
                }
                ("POST", "/api/v1/cells/local/kv/namespaces") => (
                    "201 Created",
                    r#"{"data":{"namespace":{"namespace_id":"eeeeeeeeeeeeeeeeeeeeeeeeee","title":"cli-order-cache"}}}"#
                        .to_string(),
                ),
                ("GET", "/api/v1/cells/local/r2/buckets") => {
                    ("200 OK", r#"{"data":{"buckets":[]}}"#.to_string())
                }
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
    (origin, hits)
}

#[test]
fn plane_deploy_validates_before_provisioning_and_dry_run_is_read_only() {
    let sandbox = Sandbox::new();
    let dir = sandbox.worker(
        "cli-order",
        "index.js",
        "export default { fetch() { return new Response('ok') } }\n",
    );
    let token = sandbox.path().join("token");
    std::fs::write(&token, "a".repeat(64)).expect("token");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    let (plane, hits) = deploy_validation_plane();
    let base_args = |worker_dir: &Path, dry_run: bool| {
        let mut args = vec![
            "deploy".to_string(),
            "--site".to_string(),
            plane.clone(),
            "--cell".to_string(),
            "local".to_string(),
            "--team".to_string(),
            "default".to_string(),
            "--token-file".to_string(),
            token.display().to_string(),
        ];
        if dry_run {
            args.push("--dry-run".to_string());
        }
        args.push(worker_dir.display().to_string());
        args
    };
    std::fs::write(
        dir.join("of.toml"),
        "name = \"cli-order\"\nmainModule = \"index.js\"\ncompatibilityDate = \"2024-09-25\"\n\n[bindings.kv]\nCACHE = { autoProvision = true }\n\n[bindings.r2]\nFILES = \"missing-bucket\"\n",
    )
    .expect("mixed config");
    let out = Command::new(of())
        .args(base_args(&dir, false))
        .stdin(Stdio::null())
        .env("OF_CONFIG_HOME", sandbox.config_home())
        .env_remove("OF_PROFILE")
        .env_remove("OF_PLANE_URL")
        .output()
        .expect("run of deploy");
    let stderr = text(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("bucket 'missing-bucket' not found"),
        "{stderr}"
    );
    let requests = hits.lock().unwrap().clone();
    assert!(
        !requests
            .iter()
            .any(|request| request == "POST /api/v1/cells/local/kv/namespaces"),
        "mixed validation failure created a KV namespace: {requests:?}"
    );
    assert!(
        requests
            .iter()
            .any(|request| request == "GET /api/v1/cells/local/kv/namespaces"),
        "{requests:?}"
    );

    std::fs::write(
        dir.join("of.toml"),
        "name = \"cli-order\"\nmainModule = \"index.js\"\ncompatibilityDate = \"2024-09-25\"\n\n[bindings.kv]\nCACHE = { autoProvision = true }\n\n[[tailConsumers]]\nservice = \"missing-tail\"\n",
    )
    .expect("tail config");
    let out = Command::new(of())
        .args(base_args(&dir, false))
        .stdin(Stdio::null())
        .env("OF_CONFIG_HOME", sandbox.config_home())
        .env_remove("OF_PROFILE")
        .env_remove("OF_PLANE_URL")
        .output()
        .expect("run of deploy");
    let stderr = text(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("target worker 'missing-tail' not found"),
        "{stderr}"
    );
    let requests = hits.lock().unwrap().clone();
    assert!(
        !requests
            .iter()
            .any(|request| request == "POST /api/v1/cells/local/kv/namespaces"),
        "later reference validation failure created a KV namespace: {requests:?}"
    );

    std::fs::write(
        dir.join("of.toml"),
        "name = \"cli-order\"\nmainModule = \"index.js\"\ncompatibilityDate = \"2024-09-25\"\n\n[bindings.kv]\nCACHE = { autoProvision = true }\n",
    )
    .expect("kv config");
    let out = Command::new(of())
        .args(base_args(&dir, false))
        .stdin(Stdio::null())
        .env("OF_CONFIG_HOME", sandbox.config_home())
        .env_remove("OF_PROFILE")
        .env_remove("OF_PLANE_URL")
        .output()
        .expect("run of deploy");
    let stderr = text(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        // Auto-provisioned names carry a `--<16 hex>` digest of worker+binding.
        stderr.contains("created this deploy: KV namespace 'cli-order-cache--"),
        "later write failure did not identify created resources: {stderr}"
    );
    assert!(stderr.contains("retry the deploy to reuse"), "{stderr}");
    let requests = hits.lock().unwrap().clone();
    assert!(
        requests
            .iter()
            .any(|request| request == "POST /api/v1/cells/local/kv/namespaces"),
        "{requests:?}"
    );
    assert!(
        !requests
            .iter()
            .any(|request| request.starts_with("DELETE ")),
        "{requests:?}"
    );

    let before_dry_run = hits.lock().unwrap().len();
    let out = Command::new(of())
        .args(base_args(&dir, true))
        .stdin(Stdio::null())
        .env("OF_CONFIG_HOME", sandbox.config_home())
        .env_remove("OF_PROFILE")
        .env_remove("OF_PLANE_URL")
        .output()
        .expect("run of deploy --dry-run");
    let stderr = text(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(
        hits.lock().unwrap().len(),
        before_dry_run,
        "dry run reached the plane"
    );
}
