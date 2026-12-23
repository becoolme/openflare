//! Machine-readable catalog of the `of` command tree.
//!
//! The CLI is parsed by hand in `src/bin/of.rs`; the `USAGE` banner is the
//! single place that lists commands and their options. This module turns that
//! banner into a stable catalog so `of __catalog --json` can publish it and a
//! test can compare the published catalog with `docs/cli-reference.md`.
//!
//! The parser is deliberately conservative: it only accepts the shapes used
//! by the banner (command tokens, `[--flag <value>]`, enum alternatives) and
//! ignores prose notes. A malformed new usage line therefore fails the drift
//! test instead of silently inventing a command.

use serde::Serialize;

/// One option accepted by a command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlagSpec {
    pub name: String,
    pub takes_value: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
}

/// One leaf command in the catalog. `command` is the space-separated path
/// without the leading `of`, matching the way the CLI dispatches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandSpec {
    pub command: String,
    pub path: Vec<String>,
    pub flags: Vec<FlagSpec>,
    pub destructive: bool,
    /// Maximum positional arguments after the command path, derived from the
    /// usage line. `None` means the command accepts an unbounded number (a
    /// `[key...]` style operand). This is internal: it drives strict argument
    /// validation but is not part of the published catalog JSON.
    #[serde(skip)]
    pub max_positionals: Option<usize>,
    /// Why this command does not accept `--json`. Absent when it does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json_exemption: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Catalog {
    pub schema_version: u32,
    pub commands: Vec<CommandSpec>,
}

/// Control-plane worker commands that resolve their target through
/// `plane_worker_name`, which accepts `--name <name>` as an alias of
/// `--worker <name>` (matching the `of deploy --name` spelling). The banner
/// documents only `--worker`, so the catalog adds the alias explicitly.
const WORKER_NAME_ALIAS: &[&str] = &[
    "delete",
    "hostnames add",
    "hostnames ls",
    "hostnames rm",
    "logs",
    "rollback",
    "secret bulk",
    "secret ls",
    "secret put",
    "secret rm",
    "status",
    "versions list",
];

/// Commands that destroy or overwrite durable state. They require `--yes`
/// outside an interactive terminal, and `--json` never counts as consent.
///
/// `versions prune --dry-run` and `d1 time-travel --dry-run` are read-only and
/// bypass the guard.
const DESTRUCTIVE: &[&str] = &[
    "containers build-env delete",
    "containers delete",
    "d1 delete",
    "d1 import",
    "d1 migrations apply",
    "d1 time-travel",
    "delete",
    "durable-objects delete",
    "durable-objects rename",
    "durable-objects transfer",
    "flagship delete",
    "hostnames rm",
    "hyperdrive delete",
    "k2 delete",
    "k2 unsubscribe",
    "kv bulk delete",
    "kv key delete",
    "kv namespace delete",
    "pg delete",
    "queues delete",
    "r2 bucket delete",
    "r2 object delete",
    "secret rm",
    "secrets-store delete",
    "vectorize delete",
    "versions prune",
    "workflows delete",
];

pub fn is_destructive(command: &str) -> bool {
    DESTRUCTIVE.binary_search(&command).is_ok()
}

/// Commands that deliberately do not accept `--json` yet, with a stable
/// reason code. Every command without the flag must appear here, so a new
/// command cannot silently fall outside the machine-output contract.
const JSON_EXEMPTIONS: &[(&str, &str)] = &[
    ("apps deploy", "streaming-output"),
    ("containers build-env delete", "write-command-pending"),
    ("containers build-env set", "write-command-pending"),
    ("containers builds logs", "streaming-output"),
    ("containers create", "write-command-pending"),
    ("containers delete", "write-command-pending"),
    ("containers restart", "write-command-pending"),
    ("containers rollback", "write-command-pending"),
    ("containers source connect", "write-command-pending"),
    ("containers source disconnect", "write-command-pending"),
    ("d1 create", "write-command-pending"),
    ("d1 delete", "write-command-pending"),
    ("d1 execute", "write-command-pending"),
    ("d1 export", "payload-output"),
    ("d1 import", "write-command-pending"),
    ("d1 migrations apply", "write-command-pending"),
    ("d1 migrations create", "write-command-pending"),
    ("d1 promote", "write-command-pending"),
    ("d1 query", "write-command-pending"),
    ("d1 time-travel", "write-command-pending"),
    ("delete", "write-command-pending"),
    ("dev", "long-running"),
    ("do-failover-fence", "write-command-pending"),
    ("do-migrate", "write-command-pending"),
    ("do-snapshot", "write-command-pending"),
    ("durable-objects delete", "write-command-pending"),
    ("durable-objects rename", "write-command-pending"),
    ("durable-objects transfer", "write-command-pending"),
    ("flagship delete", "write-command-pending"),
    ("flagship publish", "write-command-pending"),
    ("flagship put", "write-command-pending"),
    ("hostnames add", "write-command-pending"),
    ("hostnames rm", "write-command-pending"),
    ("hyperdrive create", "write-command-pending"),
    ("hyperdrive credential", "write-command-pending"),
    ("hyperdrive delete", "write-command-pending"),
    ("init", "write-command-pending"),
    ("k2 ack", "write-command-pending"),
    ("k2 configure", "write-command-pending"),
    ("k2 consume", "write-command-pending"),
    ("k2 create", "write-command-pending"),
    ("k2 delete", "write-command-pending"),
    ("k2 extend", "write-command-pending"),
    ("k2 nack", "write-command-pending"),
    ("k2 subscribe", "write-command-pending"),
    ("k2 unsubscribe", "write-command-pending"),
    ("kv bulk delete", "write-command-pending"),
    ("kv bulk put", "write-command-pending"),
    ("kv key delete", "write-command-pending"),
    ("kv key put", "write-command-pending"),
    ("kv namespace create", "write-command-pending"),
    ("kv namespace delete", "write-command-pending"),
    ("login", "interactive"),
    ("logout", "write-command-pending"),
    ("metrics", "payload-output"),
    ("pg create", "write-command-pending"),
    ("pg credential", "write-command-pending"),
    ("pg delete", "write-command-pending"),
    ("pg update", "write-command-pending"),
    ("promote", "write-command-pending"),
    ("queues ack", "write-command-pending"),
    ("queues consumer http add", "write-command-pending"),
    ("queues consumer http remove", "write-command-pending"),
    ("queues create", "write-command-pending"),
    ("queues delete", "write-command-pending"),
    ("queues pull", "write-command-pending"),
    ("queues send", "write-command-pending"),
    ("queues update", "write-command-pending"),
    ("r2 bucket create", "write-command-pending"),
    ("r2 bucket delete", "write-command-pending"),
    ("r2 object delete", "write-command-pending"),
    ("r2 object put", "write-command-pending"),
    ("renew", "write-command-pending"),
    ("rollback", "write-command-pending"),
    ("secret bulk", "write-command-pending"),
    ("secret put", "write-command-pending"),
    ("secret rm", "write-command-pending"),
    ("secrets-store delete", "write-command-pending"),
    ("secrets-store publish", "write-command-pending"),
    ("secrets-store put", "write-command-pending"),
    ("serve", "long-running"),
    ("tail", "streaming-output"),
    ("upgrade", "write-command-pending"),
    ("vectorize create", "write-command-pending"),
    ("vectorize delete", "write-command-pending"),
    ("versions prune", "write-command-pending"),
    ("versions retention", "write-command-pending"),
    ("versions share", "write-command-pending"),
    ("wfop", "write-command-pending"),
    ("workflows delete", "write-command-pending"),
    ("workflows upsert", "write-command-pending"),
];

fn json_exemption(command: &str) -> Option<&'static str> {
    JSON_EXEMPTIONS
        .binary_search_by_key(&command, |(name, _)| *name)
        .ok()
        .map(|index| JSON_EXEMPTIONS[index].1)
}

/// The destructive command named by `args`, if any. This scans only the
/// positional prefix (up to the first option) and keeps the longest known
/// destructive path, so a worker literally named `delete` cannot turn an
/// unrelated command into a destructive one.
pub fn destructive_command(args: &[String]) -> Option<String> {
    let mut candidate: Option<String> = None;
    let mut prefix = String::new();
    for arg in args {
        if arg == "--" || arg.starts_with('-') || arg.is_empty() {
            break;
        }
        if prefix.is_empty() {
            prefix = arg.clone();
        } else {
            prefix.push(' ');
            prefix.push_str(arg);
        }
        if is_destructive(&prefix) {
            candidate = Some(prefix.clone());
        }
    }
    candidate
}

fn parse_unsorted(usage: &str) -> Vec<CommandSpec> {
    let mut commands: Vec<CommandSpec> = Vec::new();
    for line in logical_lines(usage) {
        parse_line(&line, &mut commands);
    }
    commands
}

pub fn command_paths_in_usage_order(usage: &str) -> Vec<Vec<String>> {
    parse_unsorted(usage)
        .into_iter()
        .map(|command| command.path)
        .collect()
}

/// Parse the usage banner into a deterministic command catalog.
pub fn parse(usage: &str) -> Catalog {
    let mut commands: Vec<CommandSpec> = parse_unsorted(usage);
    commands.sort_by(|a, b| a.command.cmp(&b.command));
    for command in &mut commands {
        if is_destructive(&command.command)
            && !command.flags.iter().any(|flag| flag.name == "--yes")
        {
            command.flags.push(FlagSpec {
                name: "--yes".to_string(),
                takes_value: false,
                enum_values: Vec::new(),
                default: None,
            });
        }
        if WORKER_NAME_ALIAS.contains(&command.command.as_str())
            && command.flags.iter().any(|flag| flag.name == "--worker")
            && !command.flags.iter().any(|flag| flag.name == "--name")
        {
            command.flags.push(FlagSpec {
                name: "--name".to_string(),
                takes_value: true,
                enum_values: Vec::new(),
                default: None,
            });
        }
        for flag in &mut command.flags {
            flag.default = default_for(&command.command, &flag.name).map(str::to_string);
        }
        command.flags.sort_by(|a, b| a.name.cmp(&b.name));
        match command.command.as_str() {
            // `promote` also accepts the legacy positional worker form
            // (`promote <worker> <version>`), which the usage line documents
            // only through `--worker`.
            "promote" => command.max_positionals = Some(2),
            // The usage line spells both target forms in one group
            // (`<key> --bucket ... | <bucket>/<key>`), so the automatic count
            // sees two placeholders where one operand is valid.
            "r2 object head" | "r2 object get" => command.max_positionals = Some(1),
            "r2 object put" => command.max_positionals = Some(2),
            "r2 object delete" => command.max_positionals = None,
            // The banner groups `list|create <name>` and
            // `add|rm|ls ... <hostname>` on one line, so the automatic count
            // applies the other actions' operand to these read-only ones.
            "r2 bucket list" => command.max_positionals = Some(0),
            "hostnames ls" => command.max_positionals = Some(1),
            _ => {}
        }
        let has_json = command.flags.iter().any(|flag| flag.name == "--json");
        command.json_exemption = if has_json {
            None
        } else {
            json_exemption(&command.command).map(str::to_string)
        };
    }
    Catalog {
        schema_version: 1,
        commands,
    }
}

pub fn to_json(usage: &str) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(&parse(usage))
}

/// Markdown block embedded in `docs/cli-reference.md`. The markers let the
/// drift test compare the block exactly without touching the surrounding
/// hand-written prose.
pub const BEGIN_MARKER: &str = "<!-- BEGIN OF CLI CATALOG -->";
pub const END_MARKER: &str = "<!-- END OF CLI CATALOG -->";

pub fn to_markdown(usage: &str) -> String {
    let catalog = parse(usage);
    let mut out = String::new();
    out.push_str(BEGIN_MARKER);
    out.push('\n');
    out.push_str(
        "_Generated from the `of` usage table. Do not edit by hand; run_\n\
         _`cargo run -p of-local --bin of -- __catalog --markdown` and replace this block._\n\n",
    );
    out.push_str("| Command | Flags | JSON output |\n| --- | --- | --- |\n");
    for command in &catalog.commands {
        let flags = if command.flags.is_empty() {
            "-".to_string()
        } else {
            command
                .flags
                .iter()
                .map(render_flag)
                .collect::<Vec<_>>()
                .join(" ")
        };
        let destructive = if command.destructive {
            " (destructive)"
        } else {
            ""
        };
        let json = if command.flags.iter().any(|flag| flag.name == "--json") {
            "`--json`".to_string()
        } else if let Some(reason) = &command.json_exemption {
            format!("exempt: `{reason}`")
        } else {
            "**missing**".to_string()
        };
        out.push_str(&format!(
            "| `of {}`{} | {} | {} |\n",
            command.command, destructive, flags, json
        ));
    }
    out.push_str(END_MARKER);
    out.push('\n');
    out
}

fn render_flag(flag: &FlagSpec) -> String {
    let mut token = flag.name.clone();
    if flag.takes_value {
        if flag.enum_values.is_empty() {
            token.push_str(" <value>");
        } else {
            token.push_str(&format!(" <{}>", flag.enum_values.join("|")));
        }
    }
    let mut out = format!("`{}`", token.replace('|', "\\|"));
    if let Some(default) = &flag.default {
        out.push_str(&format!(" (default: `{default}`)"));
    }
    out
}

/// Known defaults, keyed by the command path where the default is defined.
/// Numeric defaults reflect the current CLI constants; keep this table in
/// sync with the handlers when a default changes.
fn default_for(command: &str, flag: &str) -> Option<&'static str> {
    match (command, flag) {
        (_, "--wait-ms") => Some("10000"),
        ("durable-objects export", "--timeout-ms") => Some("600000"),
        ("build" | "check" | "deploy", "--config-sandbox") => Some("node"),
        ("containers create", "--instance") => Some("basic"),
        ("d1 export", "--mode") => Some("full"),
        ("d1 import", "--format") => Some("sql"),
        ("logs", "--limit") => Some("100"),
        ("queues consumer http add", "--max-retries") => Some("3"),
        ("queues pull", "--batch-size") => Some("5"),
        ("queues pull", "--visibility-timeout-ms") => Some("30000"),
        ("queues send", "--content-type") => Some("text"),
        ("versions share", "--ttl-seconds") => Some("86400"),
        _ => None,
    }
}

/// Join continuation lines (indented `[--flag` / `--flag` / `<value>`) with
/// the preceding `  of ...` line, and expand the `(or: of ...)` forms used by
/// a few commands. Parenthetical prose notes are dropped.
fn logical_lines(usage: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut current: Option<String> = None;
    for raw in usage.lines() {
        if let Some(rest) = raw.strip_prefix("  of ") {
            if let Some(previous) = current.take() {
                push_logical(&mut out, &previous);
            }
            current = Some(rest.trim().to_string());
            continue;
        }
        let Some(line) = current.as_mut() else {
            continue;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() || (trimmed.starts_with('(') && !trimmed.starts_with("(or: of ")) {
            continue;
        }
        let start = raw.trim_start();
        if start.starts_with('[')
            || start.starts_with("--")
            || start.starts_with('<')
            || start.starts_with("(or: of ")
        {
            line.push(' ');
            line.push_str(trimmed);
        } else {
            let previous = current.take().unwrap_or_default();
            push_logical(&mut out, &previous);
        }
    }
    if let Some(previous) = current {
        push_logical(&mut out, &previous);
    }
    out
}

fn push_logical(out: &mut Vec<String>, line: &str) {
    // `(or: of ... )` is a real alternative spelling. Keep the inner command
    // and drop only the remaining prose notes.
    let mut rest = line;
    while let Some(index) = rest.find("(or: of ") {
        let inner = &rest[index + "(or: ".len()..];
        let end = inner.find(')').unwrap_or(inner.len());
        let command = strip_note(inner[..end].trim_start_matches("of "));
        if !command.is_empty() {
            out.push(expand_value_alias(command));
        }
        rest = &inner[end..];
    }
    let main = line.split("(or: of ").next().unwrap_or(line);
    let command = strip_note(main);
    if !command.is_empty() {
        out.push(expand_value_alias(command));
    }
}

/// Drop a trailing prose note such as `  (control plane)` or
/// `   (alias: of update; ...)`. Two or more spaces separate the note.
fn strip_note(line: &str) -> String {
    let mut result = line;
    if let Some(index) = result.find("  (") {
        result = &result[..index];
    }
    result.trim().to_string()
}

/// `--max-retries <n>|--message-retries <n>` is one flag alias with an inline
/// value. Split the value placeholder from the following alias so both names
/// are visible to the catalog parser.
fn expand_value_alias(line: String) -> String {
    line.replace(">|--", "> --")
}

fn parse_line(line: &str, commands: &mut Vec<CommandSpec>) {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let mut paths: Vec<Vec<String>> = vec![Vec::new()];
    let mut index = 0;
    while index < tokens.len() {
        let raw = tokens[index];
        if original_starts_value(raw) {
            break;
        }
        let token = strip_token(raw);
        if token.is_empty() || stops_path(&token) {
            break;
        }
        if token.contains('|') {
            let alternatives: Vec<&str> =
                token.split('|').filter(|part| !part.is_empty()).collect();
            if alternatives.is_empty() || !alternatives.iter().all(|part| is_command_token(part)) {
                break;
            }
            let mut expanded = Vec::with_capacity(paths.len() * alternatives.len());
            for path in &paths {
                for alternative in &alternatives {
                    let mut next = path.clone();
                    next.push((*alternative).to_string());
                    expanded.push(next);
                }
            }
            paths = expanded;
        } else {
            for path in &mut paths {
                path.push(token.clone());
            }
        }
        index += 1;
    }
    if paths.is_empty() || paths.iter().all(Vec::is_empty) {
        return;
    }

    let flags = parse_flags(&tokens[index..]);
    let max_positionals = max_positionals(&tokens[index..]);
    for path in paths {
        let command = path.join(" ");
        if let Some(existing) = commands.iter_mut().find(|item| item.command == command) {
            merge_flags(&mut existing.flags, &flags);
            existing.max_positionals = merge_positionals(existing.max_positionals, max_positionals);
        } else {
            commands.push(CommandSpec {
                command: command.clone(),
                path,
                flags: flags.clone(),
                destructive: is_destructive(&command),
                max_positionals,
                json_exemption: None,
            });
        }
    }
}

fn merge_positionals(left: Option<usize>, right: Option<usize>) -> Option<usize> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.max(right)),
        _ => None,
    }
}

/// Count the positional placeholders in a usage line, skipping option names
/// and their values. `None` means an unbounded operand (`[key...]`).
fn max_positionals(tokens: &[&str]) -> Option<usize> {
    let mut count = 0usize;
    let mut unbounded = false;
    let mut index = 0;
    while index < tokens.len() {
        let raw = tokens[index];
        let base = raw
            .trim_start_matches(['[', '('])
            .trim_end_matches([']', ')', ',']);
        if base.starts_with("--") {
            let closed = raw.trim_end_matches(',').ends_with(']');
            let inline_value = base.contains('=');
            let mut next_index = index + 1;
            if !inline_value && !closed {
                if let Some(next_raw) = tokens.get(index + 1) {
                    let next = strip_token(next_raw);
                    if next.starts_with('<') {
                        next_index = index + 2;
                        // A placeholder may contain a space, as in
                        // `--queue-id <26 chars>`.
                        if !next.contains('>') {
                            while let Some(rest) = tokens.get(next_index) {
                                next_index += 1;
                                if rest.contains('>') {
                                    break;
                                }
                            }
                        }
                    } else if !original_starts_value(next_raw)
                        && *next_raw != "--"
                        && !next.is_empty()
                        && next != "]"
                    {
                        next_index = index + 2;
                    }
                }
            }
            index = next_index;
            continue;
        }
        let token = strip_token(raw);
        if token.is_empty()
            || token == "|"
            || token == "..."
            || token == "\u{2026}"
            || token == "same"
            || token == "options"
        {
            index += 1;
            continue;
        }
        if raw.contains("...") || raw.contains('\u{2026}') {
            unbounded = true;
        }
        count += 1;
        index += 1;
    }
    (!unbounded).then_some(count)
}

fn parse_flags(tokens: &[&str]) -> Vec<FlagSpec> {
    let mut flags: Vec<FlagSpec> = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        let raw = tokens[index];
        let base = raw
            .trim_start_matches(['[', '('])
            .trim_end_matches([']', ')', ',']);
        if !base.starts_with("--") {
            index += 1;
            continue;
        }
        let closed = raw.trim_end_matches(',').ends_with(']');
        let (names, inline_value) = match base.split_once('=') {
            Some((name, _)) => (name, true),
            None => (base, false),
        };
        let names: Vec<&str> = names
            .split('|')
            .filter(|name| name.starts_with("--"))
            .collect();

        let mut takes_value = inline_value;
        let mut enum_values: Vec<String> = Vec::new();
        let mut consumed_next = false;
        if !takes_value && !closed {
            if let Some(next_raw) = tokens.get(index + 1) {
                let next = strip_token(next_raw);
                if next.starts_with('<') {
                    takes_value = true;
                    consumed_next = true;
                } else if !original_starts_value(next_raw)
                    && next_raw != &"--"
                    && !next.is_empty()
                    && next != "]"
                {
                    takes_value = true;
                    consumed_next = true;
                    enum_values = enum_values_of(&next);
                }
            }
        }

        for name in names {
            let flag = match flags.iter_mut().find(|flag| flag.name == name) {
                Some(flag) => flag,
                None => {
                    flags.push(FlagSpec {
                        name: name.to_string(),
                        takes_value: false,
                        enum_values: Vec::new(),
                        default: None,
                    });
                    flags.last_mut().expect("just pushed")
                }
            };
            flag.takes_value |= takes_value;
            for value in &enum_values {
                if !flag.enum_values.contains(value) {
                    flag.enum_values.push(value.clone());
                }
            }
        }
        index += if consumed_next { 2 } else { 1 };
    }
    flags
}

fn merge_flags(existing: &mut Vec<FlagSpec>, incoming: &[FlagSpec]) {
    for flag in incoming {
        match existing.iter_mut().find(|item| item.name == flag.name) {
            Some(item) => {
                item.takes_value |= flag.takes_value;
                for value in &flag.enum_values {
                    if !item.enum_values.contains(value) {
                        item.enum_values.push(value.clone());
                    }
                }
            }
            None => existing.push(flag.clone()),
        }
    }
}

fn original_starts_value(raw: &str) -> bool {
    raw.starts_with('[')
        || raw.starts_with("--")
        || raw.starts_with('(')
        || raw.starts_with('{')
        || raw.starts_with('"')
}

fn strip_token(token: &str) -> String {
    token
        .trim_matches(|c: char| matches!(c, '[' | ']' | '(' | ')' | ',' | '.' | '`'))
        .to_string()
}

fn stops_path(token: &str) -> bool {
    token.starts_with('<')
        || token.starts_with("--")
        || token.starts_with('{')
        || token.starts_with('"')
        || token.chars().next().is_some_and(char::is_uppercase)
        || token.contains(':')
        || token == "..."
        || token == "\u{2026}"
}

fn is_command_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn enum_values_of(token: &str) -> Vec<String> {
    if token.contains('|') {
        let values: Vec<String> = token
            .split('|')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .collect();
        if values.len() > 1 && values.iter().all(|value| is_enum_value(value)) {
            return values;
        }
        return Vec::new();
    }
    if is_enum_value(token) && token.len() >= 3 && token.chars().all(|c| !c.is_ascii_uppercase()) {
        return vec![token.to_string()];
    }
    Vec::new()
}

fn is_enum_value(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
USAGE:
  of init --root <dir> --cell <id> [--mode capnp|stub]
  of kv namespace list|create|delete [args] [--profile <name>]
  of kv bulk put|delete [json-file|-] [--wait-ms <n>]
  (all kv key/bulk commands accept [--wait-ms <n>] [--profile <name>])
  of delete [--profile <p>] --worker <name>
  of containers create <name> --image <ref> [--profile <name>]
           (or: of containers create <name> --file <json|-> [--profile <name>])
";

    #[test]
    fn expands_alternatives_and_flags() {
        let catalog = parse(SAMPLE);
        let names: Vec<&str> = catalog
            .commands
            .iter()
            .map(|command| command.command.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "containers create",
                "delete",
                "init",
                "kv bulk delete",
                "kv bulk put",
                "kv namespace create",
                "kv namespace delete",
                "kv namespace list",
            ]
        );
        let init = catalog
            .commands
            .iter()
            .find(|command| command.command == "init")
            .unwrap();
        let mode = init
            .flags
            .iter()
            .find(|flag| flag.name == "--mode")
            .unwrap();
        assert_eq!(mode.enum_values, ["capnp", "stub"]);
        assert!(mode.takes_value);

        let create = catalog
            .commands
            .iter()
            .find(|command| command.command == "containers create")
            .unwrap();
        assert!(create.flags.iter().any(|flag| flag.name == "--file"));
        assert_eq!(create.max_positionals, Some(1));
    }

    #[test]
    fn positional_limits_follow_the_usage_shape() {
        let catalog = parse(
            "USAGE:\n  of profiles\n  of deploy [same options] [<worker_dir>]\n  \
             of r2 object delete (<key> [key...] --bucket <name>|<bucket>/<key>)\n  \
             of promote --root <dir> [--worker <name>] <version_id>\n  \
             of r2 bucket list|create <name>\n  \
             of hostnames add|rm|ls --root <dir> <worker> <hostname>\n",
        );
        let limit = |command: &str| {
            catalog
                .commands
                .iter()
                .find(|spec| spec.command == command)
                .unwrap()
                .max_positionals
        };
        assert_eq!(limit("profiles"), Some(0));
        assert_eq!(limit("deploy"), Some(1));
        assert_eq!(limit("r2 object delete"), None);
        assert_eq!(limit("promote"), Some(2));
        assert_eq!(limit("r2 bucket list"), Some(0));
        assert_eq!(limit("r2 bucket create"), Some(1));
        assert_eq!(limit("hostnames ls"), Some(1));
        assert_eq!(limit("hostnames add"), Some(2));
    }

    #[test]
    fn destructive_table_is_sorted_for_binary_search() {
        assert!(DESTRUCTIVE.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn json_exemption_table_is_sorted_for_binary_search() {
        assert!(JSON_EXEMPTIONS.windows(2).all(|pair| pair[0].0 < pair[1].0));
    }

    #[test]
    fn markdown_reports_json_support_or_an_exemption() {
        let markdown = to_markdown("USAGE:\n  of profiles [--json]\n  of init --root <dir>\n");
        assert!(
            markdown.contains("| `of profiles` | `--json` | `--json` |"),
            "{markdown}"
        );
        assert!(
            markdown.contains("| `of init` | `--root <value>` | exempt: `write-command-pending` |"),
            "{markdown}"
        );
    }

    #[test]
    fn destructive_commands_expose_yes() {
        let catalog = parse(SAMPLE);
        let delete = catalog
            .commands
            .iter()
            .find(|command| command.command == "delete")
            .unwrap();
        assert!(delete.destructive);
        assert!(delete.flags.iter().any(|flag| flag.name == "--yes"));
    }

    #[test]
    fn destructive_prefix_does_not_match_worker_named_delete() {
        let args = vec!["status", "delete", "--worker", "x"]
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>();
        assert_eq!(destructive_command(&args), None);
    }

    #[test]
    fn dry_run_defaults_are_kept() {
        let catalog =
            parse("USAGE:\n  of d1 export <db> [--mode full|schema|data] [--wait-ms <n>]\n");
        let command = &catalog.commands[0];
        let mode = command
            .flags
            .iter()
            .find(|flag| flag.name == "--mode")
            .unwrap();
        assert_eq!(mode.default.as_deref(), Some("full"));
        let wait = command
            .flags
            .iter()
            .find(|flag| flag.name == "--wait-ms")
            .unwrap();
        assert_eq!(wait.default.as_deref(), Some("10000"));
    }
}
