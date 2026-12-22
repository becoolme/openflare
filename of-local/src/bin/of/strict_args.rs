//! Strict per-command option and operand validation for `of`.

use super::*;

/// Reject options and operands that the selected command does not accept.
///
/// The CLI parses flags by looking each one up by name, so a misspelled or
/// misplaced flag used to be ignored while the command ran with a different
/// target or default. The usage banner already produces a per-command flag
/// table (`cli_catalog`); enforce it centrally before dispatch.
pub(super) fn validate_strict_args(args: &[String]) -> Result<(), String> {
    let Some(cmd) = args.first() else {
        return Ok(());
    };
    if matches!(
        cmd.as_str(),
        "help" | "--help" | "-h" | "__catalog" | "version" | "--version" | "-V"
    ) {
        if matches!(cmd.as_str(), "version" | "--version" | "-V") && args.len() > 1 {
            return Err(format!(
                "`of {cmd}` takes no arguments\n\nusage:\n  of {cmd}"
            ));
        }
        return Ok(());
    }

    let catalog = of_local::cli_catalog::parse(USAGE);
    let normalized = normalize_cli_args(args);
    let Some((spec, path_len)) = matching_command(&catalog, &normalized) else {
        if let Some(top) = normalized.first() {
            if usage_commands().contains(&top.as_str()) {
                if let Some(token) = args
                    .iter()
                    .skip(1)
                    .take_while(|argument| {
                        argument.as_str() != "--"
                            && argument.as_str() != "-"
                            && argument.starts_with('-')
                    })
                    .next()
                {
                    return Err(format!(
                        "option '{token}' must follow the command path for `of {top}`\n\nusage:\n{}",
                        strict_usage(top)
                    ));
                }
            }
        }
        return Ok(());
    };
    // Secret guards must win over generic option errors: they carry the
    // actionable replacement, and the generic error would echo the token
    // (`--secret=KEY=value`) back to the terminal.
    if spec.command == "containers create" {
        reject_container_create_argv_secret(&args[1..])?;
    }
    let operands = scan_strict_args(args, spec, path_len)?;
    if let Some(max) = spec.max_positionals {
        if let Some(extra) = operands.get(max) {
            return Err(format!(
                "unexpected argument '{extra}' for `of {}`\n\nusage:\n{}",
                spec.command,
                strict_usage(&spec.command)
            ));
        }
    }
    Ok(())
}

/// Canonicalize the command aliases that dispatch accepts but the usage
/// banner spells only once (for example `update` -> `upgrade`, `ls` ->
/// `list`). Only command-path positions are rewritten; operands keep their
/// original spelling.
pub(super) fn normalize_cli_args(args: &[String]) -> Vec<String> {
    let mut normalized = args.to_vec();
    if let Some(command) = normalized.first_mut() {
        match command.as_str() {
            "update" => *command = "upgrade".into(),
            "ae" => *command = "analytics".into(),
            "container" => *command = "containers".into(),
            "app" => *command = "apps".into(),
            _ => {}
        }
    }
    match action_at(&normalized, 0).unwrap_or("") {
        "kv" => {
            if action_at(&normalized, 1) == Some("namespaces") {
                normalized[1] = "namespace".into();
            }
            if matches!(
                action_at(&normalized, 1),
                Some("namespace" | "key" | "bulk")
            ) {
                normalize_action_alias(&mut normalized, 2);
            }
        }
        "r2" => {
            if matches!(action_at(&normalized, 1), Some("bucket" | "object")) {
                normalize_action_alias(&mut normalized, 2);
            }
        }
        "d1" => {
            if action_at(&normalized, 1) == Some("migrations") {
                normalize_action_alias(&mut normalized, 2);
            } else {
                normalize_action_alias(&mut normalized, 1);
            }
        }
        "containers" => {
            if action_at(&normalized, 1) == Some("build-env") {
                normalize_action_alias(&mut normalized, 2);
            } else {
                normalize_action_alias(&mut normalized, 1);
            }
        }
        "apps" | "queues" | "flagship" | "vectorize" | "hyperdrive" | "pg" | "k2"
        | "secrets-store" | "workflows" | "durable-objects" => {
            normalize_action_alias(&mut normalized, 1);
        }
        _ => {}
    }
    if action_at(&normalized, 0) == Some("workflows") && action_at(&normalized, 1) == Some("create")
    {
        normalized[1] = "upsert".into();
    }
    normalized
}

fn action_at(args: &[String], index: usize) -> Option<&str> {
    args.get(index).map(String::as_str)
}

fn normalize_action_alias(args: &mut [String], index: usize) {
    let Some(token) = args.get_mut(index) else {
        return;
    };
    match token.as_str() {
        "ls" => *token = "list".into(),
        "rm" => *token = "delete".into(),
        _ => {}
    }
}

fn matching_command<'a>(
    catalog: &'a of_local::cli_catalog::Catalog,
    args: &[String],
) -> Option<(&'a of_local::cli_catalog::CommandSpec, usize)> {
    catalog
        .commands
        .iter()
        .filter(|spec| {
            spec.path.len() <= args.len()
                && spec
                    .path
                    .iter()
                    .zip(args)
                    .all(|(command, argument)| command == argument)
        })
        .max_by_key(|spec| spec.path.len())
        .map(|spec| (spec, spec.path.len()))
}

fn strict_allowed_flags(spec: &of_local::cli_catalog::CommandSpec) -> Vec<&str> {
    let mut allowed: Vec<&str> = spec.flags.iter().map(|flag| flag.name.as_str()).collect();
    // `--json` is a documented no-op on the machine-first control-plane
    // resource commands, and is an explicit non-interactive signal for every
    // destructive command. Keep accepting it where those contracts apply even
    // though the per-command banner does not repeat it.
    if (spec.destructive
        || matches!(
            spec.command.split(' ').next().unwrap_or(""),
            "kv" | "r2" | "d1" | "queues"
        ))
        && !allowed.contains(&"--json")
    {
        allowed.push("--json");
    }
    allowed
}

fn scan_strict_args<'a>(
    args: &'a [String],
    spec: &of_local::cli_catalog::CommandSpec,
    path_len: usize,
) -> Result<Vec<&'a str>, String> {
    let allowed = strict_allowed_flags(spec);
    let mut operands = Vec::new();
    let mut index = path_len;
    while index < args.len() {
        let token = args[index].as_str();
        if token == "--" {
            operands.extend(args[index + 1..].iter().map(String::as_str));
            break;
        }
        if let Some(raw_name) = token.strip_prefix("--") {
            let (name, has_inline_value) = match raw_name.split_once('=') {
                Some((name, _)) => (format!("--{name}"), true),
                None => (format!("--{raw_name}"), false),
            };
            if name == "--yes" && !spec.destructive && spec.command != "deploy" {
                return Err("--yes only applies to destructive commands".into());
            }
            if !allowed.contains(&name.as_str()) {
                return Err(unknown_option(&spec.command, &name, &allowed));
            }
            let takes_value = spec
                .flags
                .iter()
                .find(|flag| flag.name == name)
                .is_some_and(|flag| flag.takes_value);
            if takes_value {
                if !has_inline_value {
                    match args.get(index + 1).map(String::as_str) {
                        None | Some("--") => {
                            return Err(missing_value(&spec.command, &name));
                        }
                        Some(next) if next.starts_with("--") => {
                            return Err(missing_value(&spec.command, &name));
                        }
                        Some(_) => {}
                    }
                    index += 2;
                } else {
                    index += 1;
                }
            } else {
                if has_inline_value {
                    return Err(format!(
                        "{name} does not take a value for `of {}`\n\nusage:\n{}",
                        spec.command,
                        strict_usage(&spec.command)
                    ));
                }
                index += 1;
            }
            continue;
        }
        if token.starts_with('-') && token != "-" {
            if token == "-v" && spec.command == "dev" {
                index += 1;
                continue;
            }
            return Err(unknown_option(&spec.command, token, &allowed));
        }
        operands.push(token);
        index += 1;
    }
    Ok(operands)
}

fn unknown_option(command: &str, token: &str, allowed: &[&str]) -> String {
    let near = allowed
        .iter()
        .map(|flag| (edit_distance(token, flag), *flag))
        .filter(|(distance, flag)| *distance <= 2.max(flag.len() / 4) && *distance < flag.len())
        .min();
    let mut message = format!("unknown option '{token}' for `of {command}`");
    if let Some((_, suggestion)) = near {
        message.push_str(&format!("\n    did you mean '{suggestion}'?"));
    }
    message.push_str("\n\nusage:\n");
    message.push_str(&strict_usage(command));
    message
}

fn missing_value(command: &str, flag: &str) -> String {
    format!(
        "{flag} requires a value for `of {command}` \
         (use {flag}=<value> for a value starting with '--')\n\nusage:\n{}",
        strict_usage(command)
    )
}

fn strict_usage(command: &str) -> String {
    let top = command.split(' ').next().unwrap_or(command);
    command_usage(top).unwrap_or_else(|| format!("  of {command}\n"))
}

/// Whether an option appears before the POSIX end-of-options marker. A token
/// after `--` is an operand, even when it is spelled like a flag.
pub(super) fn has_option(args: &[String], name: &str) -> bool {
    args.iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| arg == name)
}

pub(super) fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let sub = prev[j] + usize::from(ca != *cb);
            cur.push(sub.min(prev[j + 1] + 1).min(cur[j] + 1));
        }
        prev = cur;
    }
    prev[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|part| part.to_string()).collect()
    }

    #[test]
    fn strict_args_reject_unknown_flags_and_suggest() {
        for secret in ["--secret", "--secret=TOKEN=strict-leak-check"] {
            let err = validate_strict_args(&argv(&[
                "containers",
                "create",
                "web",
                "--image",
                "nginx",
                secret,
                "TOKEN=strict-leak-check",
            ]))
            .unwrap_err();
            assert!(err.contains("must not be passed in argv"), "{err}");
            assert!(!err.contains("strict-leak-check"), "{err}");
        }
        let err = validate_strict_args(&argv(&["profiles", "--bogus-flag-xyz"])).unwrap_err();
        assert!(err.contains("--bogus-flag-xyz"), "{err}");
        assert!(err.contains("usage:"), "{err}");
        assert!(err.contains("of profiles"), "{err}");

        let err = validate_strict_args(&argv(&["deploy", "--proflie", "prod"])).unwrap_err();
        assert!(err.contains("unknown option '--proflie'"), "{err}");
        assert!(err.contains("did you mean '--profile'?"), "{err}");
        assert!(err.contains("of deploy"), "{err}");

        let err = validate_strict_args(&argv(&["profiles", "--yes"])).unwrap_err();
        assert!(
            err.contains("--yes only applies to destructive commands"),
            "{err}"
        );
    }

    #[test]
    fn strict_args_reject_missing_or_inline_bare_values() {
        let err = validate_strict_args(&argv(&["deploy", "--env"])).unwrap_err();
        assert!(err.contains("--env requires a value"), "{err}");
        let err = validate_strict_args(&argv(&["deploy", "--env", "--dry-run"])).unwrap_err();
        assert!(err.contains("--env requires a value"), "{err}");
        let err = validate_strict_args(&argv(&["deploy", "--json=true"])).unwrap_err();
        assert!(err.contains("--json does not take a value"), "{err}");
    }

    #[test]
    fn strict_args_reject_options_before_the_command_path() {
        let err = validate_strict_args(&argv(&["kv", "--profile", "p", "namespace", "list"]))
            .unwrap_err();
        assert!(err.contains("must follow the command path"), "{err}");
        assert!(err.contains("of kv"), "{err}");
    }

    #[test]
    fn strict_args_keep_end_of_options_passthrough() {
        assert!(validate_strict_args(&argv(&[
            "kv",
            "key",
            "get",
            "--namespace",
            "cache",
            "--",
            "--dash-key",
        ]))
        .is_ok());
    }

    #[test]
    fn strict_args_reject_extra_positionals() {
        let err = validate_strict_args(&argv(&["profiles", "unexpected"])).unwrap_err();
        assert!(err.contains("unexpected argument 'unexpected'"), "{err}");
        assert!(err.contains("of profiles"), "{err}");

        assert!(validate_strict_args(&argv(&["promote", "--root", "r", "w", "v"])).is_ok());
        let err = validate_strict_args(&argv(&["promote", "--root", "r", "w", "v", "extra"]))
            .unwrap_err();
        assert!(err.contains("unexpected argument 'extra'"), "{err}");
    }

    #[test]
    fn strict_args_accept_operational_and_alias_flags() {
        for args in [
            argv(&[
                "init",
                "--root",
                "r",
                "--reconfigure",
                "--control-listen",
                "127.0.0.1:9091",
                "--metrics-listen",
                "127.0.0.1:9494",
                "--provider-metrics-listen",
                "127.0.0.1:9493",
                "--of-sql-addr",
                "http://127.0.0.1:8090",
                "--of-sql-listen",
                "127.0.0.1:8090",
                "--of-sql-metrics-listen",
                "127.0.0.1:9492",
            ]),
            argv(&["probe", "--dir-sockets", "/run/of"]),
            argv(&["containers", "create", "web", "--file", "-"]),
        ] {
            assert!(validate_strict_args(&args).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn every_catalog_command_has_a_positional_limit() {
        let catalog = of_local::cli_catalog::parse(USAGE);
        for spec in &catalog.commands {
            assert!(
                spec.max_positionals.is_some() || spec.command == "r2 object delete",
                "{} has no positional limit",
                spec.command
            );
        }
        let limit = |command: &str| {
            catalog
                .commands
                .iter()
                .find(|spec| spec.command == command)
                .unwrap()
                .max_positionals
        };
        assert_eq!(limit("containers create"), Some(1));
        assert_eq!(limit("do-key"), Some(2));
        assert_eq!(limit("hostnames ls"), Some(1));
        assert_eq!(limit("login"), Some(0));
        assert_eq!(limit("queue-metrics"), Some(0));
        assert_eq!(limit("r2 bucket list"), Some(0));
        assert_eq!(limit("r2 object get"), Some(1));
        assert_eq!(limit("r2 object put"), Some(2));
        assert_eq!(limit("wfop"), Some(0));
    }

    #[test]
    fn strict_args_accept_dispatch_aliases() {
        for args in [
            argv(&["kv", "namespace", "ls"]),
            argv(&["kv", "namespaces", "ls"]),
            argv(&["r2", "object", "rm"]),
            argv(&["d1", "migrations", "ls", "db"]),
            argv(&["containers", "build-env", "rm", "web", "KEY"]),
            argv(&["workflows", "create", "wf"]),
            argv(&["hostnames", "ls", "--root", "r", "w"]),
            argv(&["dev", "-v"]),
            // Operands named like aliases must not rewrite the command.
            argv(&["containers", "logs", "rm", "--limit", "10"]),
            argv(&["containers", "rollback", "ls", "--deployment", "d"]),
            argv(&[
                "r2", "object", "get", "ls", "--bucket", "b", "--output", "out",
            ]),
            argv(&["durable-objects", "stats", "rm", "--profile", "p"]),
        ] {
            assert!(validate_strict_args(&args).is_ok(), "{args:?}");
        }
    }
}
