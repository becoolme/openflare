use super::*;

#[test]
fn unknown_command_is_short_and_suggests() {
    let e = unknown_command("dve");
    assert!(e.contains("did you mean `of dev`?"), "{e}");
    assert!(!e.contains("USAGE"));
    assert!(!unknown_command("zzzzzz").contains("did you mean"));
    assert_eq!(edit_distance("deplyo", "deploy"), 2);
    assert!(usage_commands().contains(&"dev"));
}

#[test]
fn every_catalogued_fixed_command_path_passes_subcommand_validation() {
    for path in of_local::cli_catalog::command_paths_in_usage_order(USAGE) {
        assert!(
            validate_subcommand_tokens(&path).is_ok(),
            "{} unexpectedly rejected",
            path.join(" ")
        );
    }
}

#[test]
fn unknown_subcommand_names_token_and_lists_position_alternatives() {
    let err = validate_subcommand_tokens(&argv(&["kv", "namspace", "list"])).unwrap_err();
    assert!(err.contains("unknown kv subcommand 'namspace'"), "{err}");
    assert!(err.contains("did you mean 'namespace'?"), "{err}");
    assert!(
        err.contains("valid kv subcommands: namespace, key, bulk"),
        "{err}"
    );

    let nested = validate_subcommand_tokens(&argv(&["queues", "consumer", "htp", "add", "queue"]))
        .unwrap_err();
    assert!(
        nested.contains("unknown queues consumer subcommand 'htp'"),
        "{nested}"
    );
    assert!(nested.contains("did you mean 'http'?"), "{nested}");
    assert!(
        nested.contains("valid queues consumer subcommands: http"),
        "{nested}"
    );

    let far = validate_subcommand_tokens(&argv(&["kv", "zzzzzz", "list"])).unwrap_err();
    assert!(!far.contains("did you mean"), "{far}");
    assert!(far.contains("valid kv subcommands:"), "{far}");
}

#[test]
fn subcommand_validation_keeps_aliases_and_dynamic_operands() {
    let valid: &[&[&str]] = &[
        &["kv", "namespaces", "ls"],
        &["kv", "namespace", "rm", "cache"],
        &["r2", "buckets", "ls"],
        &["hostnames", "ls", "--root", "root", "worker"],
        &["hostnames", "rm", "--root", "root", "worker", "example.com"],
        &["secret", "ls", "--root", "root"],
        &["secret", "rm", "--root", "root", "ref"],
        &["workflows", "create", "workflow", "--worker", "worker"],
        &["versions", "ls", "--worker", "worker"],
        &["versions", "--root", "root", "worker"],
        &["workflows", "--root", "root", "worker"],
        &["containers", "builds", "web"],
        &["containers", "build-env", "--secret", "set", "web", "KEY"],
    ];
    for args in valid {
        assert!(
            validate_subcommand_tokens(&argv(args)).is_ok(),
            "{} unexpectedly rejected",
            args.join(" ")
        );
    }

    let versions =
        validate_subcommand_tokens(&argv(&["versions", "lst", "worker", "--root", "root"]))
            .unwrap_err();
    assert!(versions.contains("did you mean 'list'?"), "{versions}");

    let builds =
        validate_subcommand_tokens(&argv(&["containers", "builds", "log", "web", "build-id"]))
            .unwrap_err();
    assert!(
        builds.contains("unknown containers builds subcommand 'log'"),
        "{builds}"
    );
    assert!(builds.contains("did you mean 'logs'?"), "{builds}");
}

#[test]
fn subcommand_scanner_respects_interspersed_options_and_defers_unknown_options() {
    let interspersed =
        validate_subcommand_tokens(&argv(&["kv", "--profile", "default", "namspace", "list"]))
            .unwrap_err();
    assert!(
        interspersed.contains("unknown kv subcommand 'namspace'"),
        "{interspersed}"
    );

    let bare =
        validate_subcommand_tokens(&argv(&["kv", "--json", "namspace", "list"])).unwrap_err();
    assert!(bare.contains("unknown kv subcommand 'namspace'"), "{bare}");

    assert!(validate_subcommand_tokens(&argv(&["kv", "--wat", "namespace", "list"])).is_ok());
    assert!(validate_subcommand_tokens(&argv(&["kv", "--json=true", "namspace", "list"])).is_ok());
    assert!(
        validate_subcommand_tokens(&argv(&["kv", "--profile", "--json", "namspace", "list",]))
            .is_ok()
    );
    assert!(validate_subcommand_tokens(&argv(&[
        "containers",
        "build-env",
        "--secret",
        "set",
        "web",
        "KEY",
    ]))
    .is_ok());
}

#[test]
fn command_usage_is_scoped() {
    let u = command_usage("dev").unwrap();
    assert!(u.contains("--facade-dist"), "continuation lines kept");
    assert!(!u.contains("of deploy"));
    let kv = command_usage("kv").unwrap();
    assert!(kv.contains("--wait-ms"), "kv options kept");
    assert!(command_usage("nope").is_none());
}

#[test]
fn usage_banner_spells_out_every_option() {
    // The generated catalog only knows flags named in the banner. A group
    // written as `[args]` or behind an "(all ... accept ...)" note hides
    // its real options from the docs drift check, so require every line
    // to be explicit.
    assert!(
        !USAGE.contains("[args]"),
        "replace [args] with the command's real flags"
    );
    assert!(
        !USAGE.contains("commands accept"),
        "list shared flags on every command line instead of a note"
    );
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| part.to_string()).collect()
}
