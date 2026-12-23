//! CLI argument validation contract: unknown options, unexpected operands,
//! subcommand typos and end-of-options passthrough, checked against the real
//! `of` binary.

mod cli_support;

use cli_support::*;
use std::path::Path;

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
        (
            &["features", "disable", "queues", "--tem", "t"],
            "--tem",
            Some("did you mean '--team'?"),
        ),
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
            &["features", "enabel", "queues"],
            "unknown features subcommand 'enabel' \u{2014} did you mean 'enable'?",
            "valid features subcommands: list, impact, enable, disable, reset",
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
            "valid durable-objects subcommands: list, transfer, rename, delete, stats, instances, export",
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
