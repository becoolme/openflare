//! `of` — standalone-mode control-plane CLI (T17).
//!
//! One binary: `init`, `serve`, and the day-2 ops (`deploy`,
//! `rollback`, `hostnames`, `secret`, `status`, `versions`, `renew`).
//! Ops talk to `of serve` over the management unix socket when it is
//! live; with serve down they open the root directly (the writer lock
//! serializes against a running serve). Secret values come from stdin
//! only — never argv (shell history / ps).

use of_local::cli::args::{arg, is_bare_flag, num_flag, positional, positional_with_bare};
use of_local::cli::durable_objects::cmd_durable_objects_plane;
use of_local::cli::hyperdrive::cmd_hyperdrive;
use of_local::cli::k2::cmd_k2;
use of_local::cli::output::{json_mode, print_error_json, print_json};
use of_local::cli::pg::cmd_pg;
use of_local::cli::plane::{
    cell_op_wait_ms, load_plane_config, plane_config_path, plane_context,
    plane_unreachable_message, plane_worker_base, plane_worker_name, resource_list,
    selected_plane_profile, wait_plane_op, INVALID_CREDENTIAL_HINT,
};
use of_local::cli::secrets_store::cmd_secrets_store;
use of_local::cli::vectorize::cmd_vectorize;
use of_local::cli::wfop::cmd_wfop_plane;
use of_local::cli::worker_lifecycle::{cmd_rollback_plane, cmd_versions_plane};
use of_local::cli::workflows::cmd_workflows_plane;
use of_local::hidden_input::prompt_hidden_line;
use of_local::terminal_text::sanitize_terminal_text;
use of_local::{InitParams, LocalError, OfLocal};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

// Dev-only opt-out for the of-sql fs-persistence durability guard
// (persistence.allowSameDeviceDurability). Passed by the
// `deploy/standalone` dev/CI compose stack; a production deployment
// must never pass it.
const DEV_ALLOW_SAME_DEVICE_DURABILITY: &str = "--dev-allow-same-device-durability";

const USAGE: &str = "\
of — OpenFlare CLI (standalone roots and remote control planes)
`of <command> --help` shows one command's usage.

USAGE:
  of upgrade [of-vX.Y.Z] [--check] [--force]   (alias: of update; self-update from GitHub releases)
  of queues consumer http add <name|id> [--max-retries <n>|--message-retries <n>] [--dead-letter-queue <name>] [--wait-ms <n>] [--profile <name>]
  of queues consumer http remove <name|id> [--wait-ms <n>] [--profile <name>]
  of queues pull <name|id> [--batch-size <n>] [--visibility-timeout-ms <n>] [--wait-ms <n>] [--profile <name>]
  of queues ack <name|id> --file <json|-> [--wait-ms <n>] [--profile <name>]
  of init --root <dir> --cell <id> --tenant <id> [--mode capnp|stub]
           [--facade-dist <dir>] [--workerd <path>] [--ingress-listen <addr>]
           [--control-listen <addr>] [--metrics-listen <addr>] [--provider-metrics-listen <addr>]
           [--of-sql-addr <url>] [--of-sql-listen <addr>] [--of-sql-metrics-listen <addr>]
           [--enable-containers --container-egress-interceptor-image <ref@sha256:...>]
           [--dev-allow-same-device-durability] [--reconfigure]
  of serve --root <dir> [--supervise] [--of-host-bin <p>] [--of-provider-bin <p>]
           [--of-sql-bin <p>] [--mgmt-tcp-listen <addr> --mgmt-tcp-token-file <p>]
  of dev [<worker_dir>] [--env <name>] [--listen <addr>] [--no-watch] [--no-color] [--no-logs] [--verbose|-v]
           [--workerd <p>] [--stub] [--allow-unpinned-workerd]
           [--of-host-bin <p>] [--of-provider-bin <p>] [--of-sql-bin <p>]
           [--facade-dist <dir>] [--var K:V]... [--test [--root <dir>]]
  of deploy --root <dir> [--env <name>] [--secrets-file <f|->] [--var K:V]… [--name <n>] [--tag <t>] [--preview] [--config-sandbox node|worker] [--dry-run] [<worker_dir>]
  of deploy --url <http://host:port> --token-file <p> [same options] [<worker_dir>]
  of deploy [--profile <name>] [--site <plane-api>] [--token-file <p>]
           [--cell <id>] [--team <id>] [--json] [same options] [<worker_dir>]   (control plane)
  of login [--site|--url <http://127.0.0.1:8787|https://plane>] [--profile <name>]
           [--token-file <p>] [--cell <id>] [--team <id>]      (token file, stdin, or paste)
  of login --browser --console-url <https://console> [--url <plane api>] [...]
           (approve in the browser, like `wrangler login`; admin only; OF_CONSOLE_URL works too;
            the plane API defaults to the console origin unless --url or OF_PLANE_URL is set)
  of logout [--profile <name>]
  of profiles [--json]
  of whoami [--profile <name>] [--json]
  of delete [--profile <name> | --root <dir>] --worker <name>  (control plane or standalone root)
  of kv namespace list [--profile <name>] [--json]
  of kv namespace create <title> [--profile <name>]
  of kv namespace delete <title|namespace-id> [--profile <name>]
  of kv key list (--namespace-id <id> | --namespace <title|id>) [--prefix <p>] [--cursor <c>] [--limit <n>] [--wait-ms <n>] [--profile <name>] [--json]
  of kv key get <key> (--namespace-id <id> | --namespace <title|id>) [--wait-ms <n>] [--profile <name>] [--json]
  of kv key delete <key> (--namespace-id <id> | --namespace <title|id>) [--wait-ms <n>] [--profile <name>]
  of kv key put <key> [value] (--namespace-id <id> | --namespace <title|id>) [--path <f|->]
                                  [--expiration <unix-s>] [--expiration-ttl|--ttl <s>] [--metadata <json>]
                                  [--wait-ms <n>] [--profile <name>]
  of kv bulk put|delete [json-file|-] (--namespace-id <id> | --namespace <title|id>) [--wait-ms <n>] [--profile <name>]
  of r2 bucket list [--profile <name>] [--json]
  of r2 bucket create <name> [--profile <name>]
  of r2 bucket delete <name> [--wait-ms <n>] [--profile <name>]
  of r2 object list --bucket <name> [--prefix <p>] [--cursor <c>] [--limit <n>] [--delimiter <d>] [--wait-ms <n>] [--profile <name>] [--json]
  of r2 object head (<key> --bucket <name>|<bucket>/<key>) [--wait-ms <n>] [--profile <name>] [--json]
  of r2 object get (<key> --bucket <name>|<bucket>/<key>) [--output <f|->|--file <f|->|--pipe] [--wait-ms <n>] [--profile <name>] [--json]
  of r2 object put (<key> --bucket <name>|<bucket>/<key>) [body] [--file <f|->|--pipe]
                                   [--content-type <type>] [--metadata <json>] [--wait-ms <n>] [--profile <name>]
  of r2 object delete (<key> [key...] --bucket <name>|<bucket>/<key>) [--wait-ms <n>] [--profile <name>]
  of d1 list [--profile <name>] [--json]
  of d1 create <name> [--profile <name>]
  of d1 delete <name|database-id> [--wait-ms <n>] [--profile <name>]
  of d1 query|execute (<name|database-id> | --database-id <id>) [--sql <sql>|--command <sql>|--file <f|->] [--params <json-array>] [--wait-ms <n>] [--profile <name>]
  of d1 migrations list|status (<name|database-id> | --database-id <id>) [--profile <name>] [--json]
  of d1 migrations apply (<name|database-id> | --database-id <id>)
                              [--file <json|->] [--migration <name=path>]... [--config <wrangler-file>] [--env <name>]
                              [--wait-ms <n>] [--profile <name>]
  of d1 migrations create <name|binding> <message> [--config <wrangler-file>] [--env <name>] [--profile <name>]
  of d1 promote (<name|database-id> | --database-id <id>) [--expected-epoch <n> --expected-lsn <n>]
               [--generation <gen-hex.sqlite>] [--writer-addr <url>] [--reason <text>]
               [--wait-ms <n>] [--profile <name>]
  of d1 time-travel (<name|database-id> | --database-id <id>) (--at <unix-ms> | --timestamp <unix-s|rfc3339> | --bookmark <bm>) [--dry-run] [--wait-ms <n>] [--profile <name>]
  of d1 promotions|stats (<name|database-id> | --database-id <id>) [--profile <name>] [--json]
  of d1 info (<name|database-id> | --database-id <id>) [--profile <name>] [--json]   (metadata + live stats)
  of d1 export (<name|database-id> | --database-id <id>) [--mode full|schema|data] [--table <t>]... [--output <path|->] [--wait-ms <n>] [--profile <name>]
  of d1 import (<name|database-id> | --database-id <id>) --file <path|-> [--format sql|csv] [--table <t>] [--null-value <s>|--null-empty] [--wait-ms <n>] [--profile <name>]
  of queues list [--profile <name>] [--json]
  of queues create <name> [--delivery-delay-seconds|--delivery-delay-secs <n>] [--profile <name>]
  of queues delete <name|queue-id> [--wait-ms <n>] [--profile <name>]
  of queues update <name|queue-id> (--delivery-delay-seconds|--delivery-delay-secs) <n> [--profile <name>]
  of queues send <name|queue-id> [body] [--file <f|->] [--content-type text|json|bytes] [--delay-secs <n>] [--wait-ms <n>] [--profile <name>]
  of queues stats <name|queue-id> [--profile <name>] [--json]
  of flagship list [--profile <name>] [--json]
  of flagship get <app-id> [--profile <name>] [--json]
  of flagship put <app-id> <config-file|-> [--profile <name>]
  of flagship delete <app-id> [--profile <name>]
  of flagship publish [--profile <name>]
  of vectorize list [--profile <name>] [--json]
  of vectorize create <name> --dimensions <n> --metric cosine|euclidean|dot-product [--profile <name>]
  of vectorize delete <name|index-id> [--wait-ms <n>] [--profile <name>]
  of hyperdrive list [--profile <name>] [--json]
  of hyperdrive create <name> --origin <url> --user <user> [--no-caching] [--profile <name>]
  of hyperdrive get <name|id> [--profile <name>] [--json]
  of hyperdrive delete <name|id> [--profile <name>]
  of hyperdrive credential <name|id> --user <user> [--profile <name>]
  of pg list [--profile <name>] [--json]
  of pg create <name> --endpoint <url> --tenant-slug <slug> [--read-only] [--profile <name>]
  of pg get <name|id> [--profile <name>] [--json]
  of pg update <name|id> [--endpoint <url>] [--tenant-slug <slug>] [--read-only|--read-write] [--profile <name>]
  of pg delete <name|id> [--profile <name>]
  of pg credential <name|id> [--profile <name>]
  of k2 list [--profile <name>] [--json]
  of k2 create <stream> [--profile <name>]
  of k2 get <name|stream-id> [--profile <name>] [--json]
  of k2 delete <name|stream-id> [--wait-ms <n>] [--profile <name>]
  of k2 subscribe <stream> <name> [--start-at earliest|latest] [--wait-ms <n>] [--profile <name>]
  of k2 subscriptions <stream> [--wait-ms <n>] [--profile <name>] [--json]
  of k2 unsubscribe <stream> <subscription-id> [--wait-ms <n>] [--profile <name>]
  of k2 consume <stream> <subscription-id> --worker <id> [--max-records <n>] [--wait-ms <n>] [--profile <name>]
  of k2 ack <stream> <subscription-id> <batch-id> [--worker <id>] [--wait-ms <n>] [--profile <name>]
  of k2 nack <stream> <subscription-id> <batch-id> [--worker <id>] [--wait-ms <n>] [--profile <name>]
  of k2 extend <stream> <subscription-id> <batch-id> --worker <id> [--wait-ms <n>] [--profile <name>]
  of k2 config <stream> [--wait-ms <n>] [--profile <name>] [--json]
  of k2 configure <stream> --retention-seconds <n> [--wait-ms <n>] [--profile <name>]
  of secrets-store list [--profile <name>] [--json]
  of secrets-store put <store-id> <secret-name> [--profile <name>]
  of secrets-store delete <store-id> <secret-name> [--profile <name>]
  of secrets-store publish [--profile <name>]
  of containers list [--profile <name>] [--json]
  of containers info <name> [--profile <name>] [--json]
  of containers templates [--profile <name>] [--json]
  of containers build-env list <name> [--profile <name>] [--json]
  of containers build-env set <name> KEY=VALUE [--profile <name>]
  of containers build-env set <name> KEY --secret [--profile <name>]   (secret value on stdin)
  of containers build-env delete <name> KEY [--profile <name>]
  of containers create <name> --image <ref> --port <name:port[:http|tcp]>...
           [--env K=V]... [--var K=V]... [--secret-file <path|->] [--instance <preset>] [--replicas <n>]
           [--volume <name:mount:sizeGb[:ro]>]... [--project <slug>] [--environment <slug>]
           [--restart-policy always|onFailure] [--auto-domain] [--credential <ref>] [--profile <name>]
           (or: of containers create <name> --file <json|-> [--profile <name>])   (control plane)
  of containers delete <name> [--purge-volumes] [--profile <name>]
  of containers restart <name> [--profile <name>]
  of containers rollback <name> --deployment <id> [--profile <name>]
  of containers deployments <name> [--profile <name>] [--json]
  of containers logs <name> [--limit <n>] [--level <lvl>] [--q <text>] [--profile <name>] [--json]
  of containers builds <name> [--limit <n>] [--profile <name>] [--json]
  of containers builds logs <name> <build-id> [--follow] [--profile <name>]
  of containers source show <name> [--profile <name>] [--json]
  of containers source connect <name> --installation <id> --repo <owner/name> --branch <b>
           [--root <dir>] [--dockerfile <path>] [--target <t>] [--build-arg K=V]... [--profile <name>]
  of containers source disconnect <name> [--profile <name>]
  of analytics query <dataset> [--sql <sql>|--file <f|->] [--wait-ms <n>] [--profile <name>] [--json]
  of check [--env <name>] [--var K:V]… [--tag <t>] [--config-sandbox node|worker] [--json] [<worker_dir>]
  of build [--env <name>] [--var K:V]… [--tag <t>] [--config-sandbox node|worker] [--json] [<worker_dir>]
  of build --format openflare-artifact --output <dir> [--env <name>] [--var K:V]… [--tag <t>]
           [--name <n>] [--config-sandbox node|worker] [<worker_dir>]
  of artifact verify [--json] <artifact-dir>
  of promote --root <dir> [--worker <name|workerId>] <version_id>
  of logs --root <dir> <worker> [--follow] [--since <dur>] [--level <lvl>] [--json]
  of logs [--profile <p>] --worker <name> [--limit <n>] [--json]   (control plane; human lines by default, --json for the snapshot document)
  of tail [--profile <p>] <worker> [--format json|pretty] [--status <status>] [--search <text>]
                              [--level <lvl>]   (control-plane live tail)
                              (pretty timestamps are local time with UTC offset)
  of doctor [--root <dir>] [--env <name>] [--json] [--strict]   (standalone root or control-plane profile)
  of rollback --root <dir> <worker> <version_id>
  of rollback [--profile <p>] --worker <name> <version_id>   (control plane)
  of hostnames add --root <dir> <worker> <hostname>
  of hostnames rm  --root <dir> <worker> <hostname>
  of hostnames ls  --root <dir> <worker> [--json]
  of hostnames add|rm [--profile <p>] --worker <name> [hostname]   (control plane)
  of hostnames ls [--profile <p>] --worker <name> [--json]   (control plane)
  of secret put --root <dir> <secret_ref>        (standalone; value on stdin)
  of secret rm  --root <dir> <secret_ref>
  of secret ls  --root <dir> [--json]
  of secret put [--profile <p>] --worker <name> <KEY>   (control plane; value on stdin)
  of secret bulk [--profile <p>] --worker <name> [file|-] [--format json|dotenv]
                                (file or stdin: {\"KEY\":\"value\"} — null deletes — or dotenv)
  of secret rm  [--profile <p>] --worker <name> <KEY>
  of secret ls  [--profile <p>] --worker <name> [--json]
  of status  --root <dir> [--json]
  of status [--profile <name>] --worker <name> [--json]                 (control plane)
  of versions --root <dir> <worker> [--json]
  of versions list --root <dir> <worker> [--json]
  of versions list [--profile <p>] --worker <name> [--json]           (control plane)
  of versions prune --root <dir> [<worker>] [--dry-run] [--max-age-days <n>] [--max-count <n>]
  of versions retention --root <dir> [--auto|--no-auto] [--max-age-days <n>] [--max-count <n>]
  of versions share --root <dir> [--worker <name|workerId>] [--ttl-seconds <n>] <version_id>
  of renew   --root <dir>
  of key     --root <dir> [--json]                        (print trusted public key)
  of health  --root <dir> [--json]                        (mgmt /healthz → exit code)
  of probe   --url <http://host:port/path> | --file <path> | --dir-sockets <dir> [--json]
  of do-snapshot --root <dir> --worker <name> --class <uniqueKey> --tenant <id>
  of do-migrate  --root <dir> --worker <name> --class <uniqueKey> --tenant <id> --target-epoch <n>
  of do-failover-fence --root <dir> --worker <name> --class <uniqueKey> --tenant <id> --expect-epoch <n> --reserved-for <holderId>
  of worker-id --root <dir> <name|workerId> [--json]      (print workerId, one line)
  of do-key    --root <dir> <name|workerId> <className> [--json]  (print class uniqueKey)
  of workflows --root <dir> <name|workerId> [--json]      (print declared workflows JSON)
  of workflows list --worker <name> [--profile <name>] [--json]
  of workflows upsert <workflow> --worker <name> --class-name <class> --binding <env>
                   [--limits-steps <n>] [--script-name <worker>] [--profile <name>]
  of workflows delete <workflow> --worker <name> [--profile <name>]
  of workflows stats <workflow> --worker <name> [--profile <name>] [--json]
  of workflows instances <workflow> [--profile <name>] [--json]
  of durable-objects list --worker <name> [--profile <name>] [--json]
  of durable-objects transfer --worker <name> --from-script <worker> --from <class> --to <class> [--profile <name>]
  of durable-objects rename --worker <name> --from <class> --to <class> [--profile <name>]
  of durable-objects delete --worker <name> --class <class> [--profile <name>]
  of durable-objects stats <class> [--profile <name>] [--json]
  of durable-objects instances <class> [--profile <name>] [--json]
  of wfop --root <dir> --worker <name|id> --workflow <name> --op <create|get|action|delete|sendEvent>
            [--instance <id>] [--action <pause|resume|restart|terminate>]
            [--params <json>] [--event-type <t>] [--payload <json>] [--tenant <id>]
  of wfop [--profile <p>] --worker <name> --workflow <name> --op <create|get|action|delete|sendEvent>  (control plane)
  of metrics --root <dir>                        (Prometheus text off the mgmt socket)
  of queue-metrics --root <dir> (--queue-id <26 chars> | --queue-name <name> [--tenant <id>]) [--json]
";

/// `of` / `of --help`: the everyday commands only. The full reference
/// (standalone roots, operator tools) is `of help --all`.
const HELP: &str = "\
of — run and deploy Workers on OpenFlare (reads your wrangler config)

USAGE: of <command> [options]

Develop
  of dev [dir]           run the Worker locally with live reload
  of check [dir]         validate config and bundle without deploying
  of build [dir]         bundle the Worker (in memory by default)

Deploy
  of login               sign in to an OpenFlare control plane
  of deploy [dir]        deploy the Worker
  of logs --worker <n>   show recent logs
  of tail <worker>       live-tail logs from the control plane
  of versions            list, roll back, share versions (also: of rollback)
  of secret              manage Worker secrets
  of status --worker <n> show a deployed Worker

Resources
  of kv | r2 | d1 | queues | vectorize | hyperdrive | workflows | durable-objects

More
  of whoami | logout | profiles   account and profiles
  of doctor                       diagnose local setup (standalone root or control plane)
  of upgrade                      update of to the latest release
  of --version

`[dir]` defaults to the current directory.
Run `of <command> --help` for a command's options, `of help --all` for every command.
";

#[tokio::main]
async fn main() -> ExitCode {
    // T37b-r: without a subscriber every tracing::info!/error! in
    // serve's dispatch/renewal/supervision loops is silently dropped
    // (e2e saw "of" emit zero log lines while the dispatcher failed).
    let args: Vec<String> = std::env::args().skip(1).collect();
    // `of dev` keeps the terminal for its own status and the worker's
    // logs; the control plane's info chatter needs `--verbose`.
    let quiet_dev = args.first().is_some_and(|c| c == "dev")
        && !args.iter().any(|a| a == "--verbose" || a == "-v");
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new(if quiet_dev { "warn" } else { "info" })
            }),
        )
        .init();
    let update = of_local::update_check::start(option_env!("OF_RELEASE_TAG"), &args);
    let json_errors = json_mode(&args);
    let code = match run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let message = of_local::terminal_text::sanitize_terminal_text(&e);
            if json_errors {
                print_error_json(&message);
            } else {
                eprintln!("of: {message}");
            }
            ExitCode::FAILURE
        }
    };
    if let Some(update) = update {
        of_local::update_check::finish(update).await;
    }
    code
}

/// The Worker directory for check/build/deploy: the first positional, or
/// the current directory (like `of dev` and `wrangler`). Fails early with
/// a wrangler-style explanation when the directory holds no Worker config.
fn worker_dir_arg(pos: &[String], cmd: &str) -> Result<String, String> {
    let dir = pos.first().cloned().unwrap_or_else(|| ".".to_string());
    let p = std::path::Path::new(&dir);
    if !p.is_dir() {
        return Err(format!("{dir} is not a directory"));
    }
    if !of_local::has_worker_config(p) {
        return Err(of_local::missing_config_message(p, Some(cmd)));
    }
    Ok(dir)
}

fn root_of(args: &[String]) -> Result<PathBuf, String> {
    arg(args, "--root")
        .map(PathBuf::from)
        .ok_or_else(|| "--root required".to_string())
}

/// `--config-sandbox node|worker` (also `--config-sandbox=worker`).
/// Defaults to `node` — the historical loader child — so existing projects
/// and scripts keep byte-identical behaviour.
fn config_sandbox(args: &[String]) -> Result<of_local::ConfigSandbox, String> {
    let mut value: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--config-sandbox" {
            let next = args.get(i + 1).map(String::as_str);
            match next {
                Some(v) if !v.starts_with("--") => {
                    value = Some(v);
                    i += 2;
                    continue;
                }
                _ => return Err("--config-sandbox requires node|worker".into()),
            }
        }
        if let Some(v) = a.strip_prefix("--config-sandbox=") {
            value = Some(v);
        }
        i += 1;
    }
    match value {
        None => Ok(of_local::ConfigSandbox::Node),
        Some(v) => of_local::ConfigSandbox::parse(v)
            .ok_or_else(|| format!("--config-sandbox must be node|worker (got '{v}')")),
    }
}

/// Reject options and operands that the selected command does not accept.
///
/// The CLI parses flags by looking each one up by name, so a misspelled or
/// misplaced flag used to be ignored while the command ran with a different
/// target or default. The usage banner already produces a per-command flag
/// table (`cli_catalog`); enforce it centrally before dispatch.
fn validate_strict_args(args: &[String]) -> Result<(), String> {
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
fn normalize_cli_args(args: &[String]) -> Vec<String> {
    let mut normalized = args.to_vec();
    if let Some(command) = normalized.first_mut() {
        match command.as_str() {
            "update" => *command = "upgrade".into(),
            "ae" => *command = "analytics".into(),
            "container" => *command = "containers".into(),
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
        "queues" | "flagship" | "vectorize" | "hyperdrive" | "pg" | "k2" | "secrets-store"
        | "workflows" | "durable-objects" => {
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
            if name == "--yes" && !spec.destructive {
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

async fn run(args: Vec<String>) -> Result<(), String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        print!("{HELP}");
        return Ok(());
    };
    if matches!(cmd, "help" | "--help" | "-h") {
        match args.get(1).map(String::as_str) {
            Some("--all" | "-a") => print!("{USAGE}"),
            Some(topic) => print_command_help(topic)?,
            None => print!("{HELP}"),
        }
        return Ok(());
    }
    // `of <cmd> --help|-h` prints only that command's usage lines.
    if matches!(args.get(1).map(String::as_str), Some("--help" | "-h")) {
        return print_command_help(cmd);
    }
    validate_subcommand_tokens(&args)?;
    validate_strict_args(&args)?;
    confirm_destructive(&args)?;
    match cmd {
        "--version" | "-V" | "version" => {
            // `OF_RELEASE_TAG` is stamped at release-build time by
            // .github/workflows/release.yml; source builds fall back
            // to the crate version.
            let tag = option_env!("OF_RELEASE_TAG").unwrap_or(env!("CARGO_PKG_VERSION"));
            println!("of {tag}");
            Ok(())
        }
        "upgrade" | "update" => {
            of_local::update_check::upgrade(option_env!("OF_RELEASE_TAG"), &args[1..]).await
        }
        "init" => cmd_init(&args[1..]),
        "serve" => cmd_serve(&args[1..]).await,
        "dev" => cmd_dev(&args[1..]).await,
        "login" => cmd_login(&args[1..]).await,
        "logout" => cmd_logout(&args[1..]),
        "profiles" => cmd_profiles(&args[1..]),
        "whoami" => cmd_whoami(&args[1..]).await,
        "kv" => cmd_kv(&args[1..]).await,
        "analytics" | "ae" => cmd_analytics(&args[1..]).await,
        "r2" => cmd_r2(&args[1..]).await,
        "d1" => cmd_d1(&args[1..]).await,
        "queues" => cmd_queues(&args[1..]).await,
        "flagship" => cmd_flagship(&args[1..]).await,
        "vectorize" => cmd_vectorize(&args[1..]).await,
        "hyperdrive" => cmd_hyperdrive(&args[1..]).await,
        "pg" => cmd_pg(&args[1..]).await,
        "k2" => cmd_k2(&args[1..]).await,
        "secrets-store" => cmd_secrets_store(&args[1..]).await,
        "containers" | "container" => cmd_containers(&args[1..]).await,
        "durable-objects" => cmd_durable_objects_plane(&args[1..]).await,
        "deploy" => cmd_deploy(&args[1..]).await,
        "delete" => {
            // `--root` selects the standalone root (same dispatch rule
            // as rollback/versions/status): delete the worker locally,
            // publishing DO tombstones for its keys (#438). Without it
            // the command deletes through the control plane.
            if arg(&args[1..], "--root").is_some() {
                let root = root_of(&args[1..])?;
                return cmd_delete_local(&root, &args[1..]);
            }
            cmd_delete_plane(&args[1..]).await
        }
        "check" => cmd_check(&args[1..]),
        "build" => cmd_build(&args[1..]),
        "artifact" => cmd_artifact(&args[1..]),
        "logs" => cmd_logs(&args[1..]).await,
        "tail" => cmd_tail(&args[1..]).await,
        "doctor" => cmd_doctor(&args[1..]).await,
        "rollback" => {
            if arg(&args[1..], "--root").is_none() {
                return cmd_rollback_plane(&args[1..]).await;
            }
            let root = root_of(&args[1..])?;
            let pos = positional(&args[1..]);
            let (worker, version) = (
                pos.first().ok_or("worker required")?.clone(),
                pos.get(1).ok_or("version required")?.clone(),
            );
            let revision = direct(&root, |l| l.rollback(&worker, &version))?;
            println!("{revision}");
            Ok(())
        }
        "promote" => {
            let root = root_of(&args[1..])?;
            let pos = positional(&args[1..]);
            // Accept both `promote --worker W <version>` and
            // `promote <worker> <version>`; a lone version id is
            // resolved globally and rejected when ambiguous.
            let (hint, version) = match (arg(&args[1..], "--worker"), pos.as_slice()) {
                (Some(worker), [version, ..]) => (Some(worker.to_string()), version.clone()),
                (None, [worker, version, ..]) => (Some(worker.clone()), version.clone()),
                (None, [version]) => (None, version.clone()),
                _ => return Err("version required".into()),
            };
            let result = direct(&root, |l| l.promote_version(&version, hint.as_deref()))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&result).unwrap_or_default()
            );
            Ok(())
        }
        "hostnames" => cmd_hostnames(&args[1..]).await,
        "secret" => cmd_secret(&args[1..]).await,
        "status" => {
            if arg(&args[1..], "--root").is_none() {
                let (client, base) = plane_worker_base(&args[1..]).await?;
                print_json(&client.get(&base).await?);
                return Ok(());
            }
            let root = root_of(&args[1..])?;
            let st = direct(&root, |l| {
                serde_json::to_value(l.status()?).map_err(|_| LocalError::State("serde"))
            })?;
            // T25/M2: merge the host supervisor's on-disk status
            // (see `host_status_view`) — tenant state, last failure
            // reason and circuit state become visible without
            // reaching the host control listener.
            let host = host_status_view(&root);
            // B12: metrics summary — best-effort fetch from the host
            // control listener (`null` when controlListen is unset).
            let metrics = of_local::serve::metrics_summary(&root)
                .unwrap_or_else(|| serde_json::json!({"reachable": false}));
            let merged = serde_json::json!({"local": st, "host": host, "metrics": metrics});
            println!(
                "{}",
                serde_json::to_string_pretty(&merged).unwrap_or_default()
            );
            Ok(())
        }
        "versions" => {
            if arg(&args[1..], "--root").is_none() {
                return cmd_versions_plane(&args[1..]).await;
            }
            let root = root_of(&args[1..])?;
            let pos = positional(&args[1..]);
            match pos.first().map(String::as_str) {
                // Preview retention GC. `prune [<worker>]` accepts a
                // worker OR nothing (every worker); `--dry-run` lists
                // candidates without writing. Policy overrides are
                // one-off and never persisted.
                Some("prune") => {
                    let request = of_local::PruneRequest {
                        worker: pos
                            .get(1)
                            .cloned()
                            .or_else(|| arg(&args[1..], "--worker").map(str::to_string)),
                        dry_run: args.iter().any(|a| a == "--dry-run"),
                        max_age_days: num_flag(&args[1..], "--max-age-days")?,
                        max_count: num_flag(&args[1..], "--max-count")?,
                    };
                    let result = direct(&root, |l| l.prune_versions(&request))?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&result).unwrap_or_default()
                    );
                    Ok(())
                }
                // Signed, expiring preview URL for one version. The
                // token is bound to (versionId, workerId); sharing it
                // never changes state.
                Some("share") => {
                    let version = pos.get(1).ok_or("version required")?.clone();
                    let ttl_secs =
                        num_flag::<u64>(&args[1..], "--ttl-seconds")?.unwrap_or(24 * 60 * 60);
                    let result = direct(&root, |l| {
                        l.share_version(&version, arg(&args[1..], "--worker"), ttl_secs)
                    })?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&result).unwrap_or_default()
                    );
                    Ok(())
                }
                // Stored policy: print it, or apply a partial update.
                Some("retention") => {
                    let auto = args.iter().any(|a| a == "--auto");
                    let no_auto = args.iter().any(|a| a == "--no-auto");
                    if auto && no_auto {
                        return Err("use either --auto or --no-auto, not both".into());
                    }
                    let update = of_local::RetentionUpdate {
                        enabled: if no_auto {
                            Some(false)
                        } else if auto {
                            Some(true)
                        } else {
                            None
                        },
                        max_age_days: num_flag(&args[1..], "--max-age-days")?,
                        max_count: num_flag(&args[1..], "--max-count")?,
                    };
                    let policy = if update.is_empty() {
                        direct(&root, |l| l.retention())?
                    } else {
                        direct(&root, |l| l.set_retention(&update))?
                    };
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&policy).unwrap_or_default()
                    );
                    Ok(())
                }
                _ => {
                    // `versions list <worker>` and the legacy
                    // `versions <worker>` are the same read-only query.
                    let rest = if pos.first().is_some_and(|p| p == "list") {
                        &pos[1..]
                    } else {
                        &pos[..]
                    };
                    let worker = match rest.first() {
                        Some(worker) => worker.clone(),
                        None => arg(&args[1..], "--worker")
                            .ok_or("worker required")?
                            .to_string(),
                    };
                    let v = direct(&root, |l| l.versions(&worker))?;
                    println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
                    Ok(())
                }
            }
        }
        // P3c-2-r2: read-only identity queries — single-line stdout so
        // scripts never grep `of status` JSON positionally (pretty
        // output sorts keys alphabetically; `name` and `workerId` are
        // NOT adjacent → the old shell grep silently no-matched and
        // `set -e` killed the e2e with no diagnostic).
        "worker-id" => {
            let root = root_of(&args[1..])?;
            let pos = positional(&args[1..]);
            let q = pos
                .first()
                .ok_or("worker name or workerId required")?
                .clone();
            let wid = direct(&root, |l| l.resolve_worker_id(&q))?;
            if json_mode(&args[1..]) {
                print_json(&serde_json::json!({"workerId": wid}));
            } else {
                println!("{wid}");
            }
            Ok(())
        }
        "do-key" => {
            let root = root_of(&args[1..])?;
            let pos = positional(&args[1..]);
            let worker = pos
                .first()
                .ok_or("worker name or workerId required")?
                .clone();
            let class = pos.get(1).ok_or("DO class name required")?.clone();
            let key = direct(&root, |l| l.do_class_key(&worker, &class))?;
            if json_mode(&args[1..]) {
                print_json(&serde_json::json!({"uniqueKey": key}));
            } else {
                println!("{key}");
            }
            Ok(())
        }
        "workflows" => {
            let action = args.get(1).map(String::as_str).unwrap_or("");
            if matches!(
                action,
                "list" | "ls" | "upsert" | "create" | "delete" | "rm" | "stats" | "instances"
            ) {
                return cmd_workflows_plane(&args[1..]).await;
            }
            let root = root_of(&args[1..])?;
            let pos = positional(&args[1..]);
            let worker = pos
                .first()
                .ok_or("worker name or workerId required")?
                .clone();
            let list = direct(&root, |l| l.workflows(&worker))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&list).map_err(|_| "json")?
            );
            Ok(())
        }
        "wfop" => {
            if arg(&args[1..], "--root").is_some() {
                cmd_wfop(&args[1..])
            } else {
                cmd_wfop_plane(&args[1..]).await
            }
        }
        "renew" => {
            let root = root_of(&args[1..])?;
            let r = direct(&root, |l| l.renew())?;
            println!("{r}");
            Ok(())
        }
        "health" => {
            let root = root_of(&args[1..])?;
            cmd_health(&root, json_mode(&args[1..]))
        }
        // T37b-r: dump the in-process dispatcher metrics (of_queue_*)
        // over the mgmt socket — e2e diag and operators read these
        // directly when delivery stalls.
        "metrics" => {
            let root = root_of(&args[1..])?;
            cmd_metrics(&root)
        }
        // T37b-r4: queue backlog — signed GET /queues/{id}/metrics on
        // of-sql (visible/inFlight/dead counts). Diag path for
        // "send returned ok but nothing delivered".
        "queue-metrics" => {
            let root = root_of(&args[1..])?;
            let (id, name) = (
                arg(&args[1..], "--queue-id"),
                arg(&args[1..], "--queue-name"),
            );
            let queue_id = match (id, name) {
                (Some(i), None) => i.to_string(),
                (None, Some(n)) => of_local::worker_pkg::derive_queue_id(
                    arg(&args[1..], "--tenant").unwrap_or("local"),
                    n,
                )
                .map_err(|e| e.to_string())?,
                _ => return Err("require exactly one of --queue-id | --queue-name".into()),
            };
            cmd_queue_metrics(&root, &queue_id, json_mode(&args[1..]))
        }
        "probe" => cmd_probe(&args[1..]),
        "do-snapshot" => cmd_do_admin(&args[1..], "snapshot"),
        "do-migrate" => cmd_do_admin(&args[1..], "migrate"),
        "do-failover-fence" => cmd_do_admin(&args[1..], "failover-fence"),
        // Hidden machine-readable command tree. Kept out of HELP/USAGE so it
        // does not become part of the user-facing surface; the docs drift test
        // reads it through `--markdown`.
        "__catalog" => cmd_catalog(&args[1..]),
        "key" => {
            let root = root_of(&args[1..])?;
            let l = OfLocal::open(&root).map_err(|e| e.to_string())?;
            let k = l.trusted_key().map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "keyId": k.key_id, "publicKey": k.public_key,
                }))
                .unwrap_or_default()
            );
            Ok(())
        }
        _ => Err(unknown_command(cmd)),
    }
}

/// Hidden `of __catalog`: publish the parsed command tree for docs drift and
/// tooling. `--markdown` emits the block embedded in `docs/cli-reference.md`.
fn cmd_catalog(args: &[String]) -> Result<(), String> {
    let json = args.iter().any(|a| a == "--json");
    let markdown = args.iter().any(|a| a == "--markdown");
    if args.iter().any(|a| a != "--json" && a != "--markdown") || (json && markdown) {
        return Err("usage: of __catalog --json|--markdown".into());
    }
    if markdown {
        print!("{}", of_local::cli_catalog::to_markdown(USAGE));
        return Ok(());
    }
    if json {
        let out = of_local::cli_catalog::to_json(USAGE).map_err(|e| e.to_string())?;
        println!("{out}");
        return Ok(());
    }
    Err("usage: of __catalog --json|--markdown".into())
}

/// Whether an option appears before the POSIX end-of-options marker. A token
/// after `--` is an operand, even when it is spelled like a flag.
fn has_option(args: &[String], name: &str) -> bool {
    args.iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| arg == name)
}

/// Destructive commands must be confirmed with `--yes` unless a person
/// answers an interactive prompt. Non-TTY stdin and `--json` never imply
/// consent. A read-only `--dry-run` of prune/time-travel stays allowed.
fn confirm_destructive(args: &[String]) -> Result<(), String> {
    let normalized = normalize_cli_args(args);
    let Some(command) = of_local::cli_catalog::destructive_command(&normalized) else {
        if has_option(args, "--yes")
            && args
                .first()
                .is_some_and(|cmd| usage_commands().contains(&cmd.as_str()))
        {
            return Err("--yes only applies to destructive commands".into());
        }
        return Ok(());
    };
    if has_option(args, "--yes") {
        return Ok(());
    }
    if has_option(args, "--dry-run")
        && matches!(command.as_str(), "versions prune" | "d1 time-travel")
    {
        return Ok(());
    }
    if !json_mode(args) && std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        use std::io::Write;
        eprint!("of {command} is destructive; type 'yes' to continue: ");
        let _ = std::io::stderr().flush();
        let mut answer = String::new();
        std::io::stdin()
            .read_line(&mut answer)
            .map_err(|e| format!("read confirmation: {e}"))?;
        if answer.trim() == "yes" {
            return Ok(());
        }
        return Err(format!("of {command} aborted"));
    }
    Err(format!(
        "of {command} is destructive; pass --yes to confirm \
         (stdin is not a terminal or --json is set)"
    ))
}

/// Top-level command names, as they appear in USAGE (`  of <name> ...`).
fn usage_commands() -> Vec<&'static str> {
    let mut v: Vec<&str> = USAGE
        .lines()
        .filter_map(|l| l.strip_prefix("  of "))
        .filter_map(|l| l.split_whitespace().next())
        .filter(|w| {
            w.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

#[derive(Default)]
struct SubcommandNode {
    terminal: bool,
    children: Vec<(String, SubcommandNode)>,
}

impl SubcommandNode {
    fn child_mut(&mut self, token: &str) -> &mut SubcommandNode {
        let index = match self.children.iter().position(|(name, _)| name == token) {
            Some(index) => index,
            None => {
                self.children
                    .push((token.to_string(), SubcommandNode::default()));
                self.children.len() - 1
            }
        };
        &mut self.children[index].1
    }

    fn child(&self, token: &str) -> Option<&SubcommandNode> {
        self.children
            .iter()
            .find(|(name, _)| name == token)
            .map(|(_, child)| child)
    }
}

fn subcommand_tree(family: &str) -> SubcommandNode {
    let mut root = SubcommandNode::default();
    for path in of_local::cli_catalog::command_paths_in_usage_order(USAGE) {
        if path.first().map(String::as_str) != Some(family) {
            continue;
        }
        let mut node = &mut root;
        for token in path.iter().skip(1) {
            node = node.child_mut(token);
        }
        node.terminal = true;
    }
    root
}

fn canonical_subcommand_family(cmd: &str) -> &str {
    match cmd {
        "ae" => "analytics",
        "container" => "containers",
        _ => cmd,
    }
}

fn canonical_subcommand_token<'a>(
    parent: &str,
    token: &'a str,
    node: &SubcommandNode,
    root_mode: bool,
) -> &'a str {
    match (parent, token) {
        ("kv", "namespaces") => "namespace",
        ("r2", "buckets") => "bucket",
        ("workflows", "create") => "upsert",
        ("versions", "ls") if !root_mode => "list",
        ("versions", "ls") => token,
        (_, "ls") if node.child("list").is_some() => "list",
        (_, "rm") if node.child("delete").is_some() => "delete",
        _ => token,
    }
}

fn family_option_names(
    family: &str,
) -> (
    std::collections::BTreeSet<String>,
    std::collections::BTreeSet<String>,
) {
    let mut value_options = std::collections::BTreeSet::new();
    let mut bare_options = std::collections::BTreeSet::new();
    for command in of_local::cli_catalog::parse(USAGE).commands {
        if command.path.first().map(String::as_str) != Some(family) {
            continue;
        }
        for flag in command.flags {
            if flag.takes_value {
                value_options.insert(flag.name);
            } else {
                bare_options.insert(flag.name);
            }
        }
    }
    (value_options, bare_options)
}

fn subcommand_positional_prefix(
    args: &[String],
    value_options: &std::collections::BTreeSet<String>,
    bare_options: &std::collections::BTreeSet<String>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let token = &args[index];
        if token == "--" {
            out.extend(args[index + 1..].iter().cloned());
            break;
        }
        if token.starts_with("--") {
            let (name, inline_value) = split_resource_option(token);
            if !inline_value && (bare_options.contains(name) || is_bare_flag(name)) {
                index += 1;
                continue;
            }
            if value_options.contains(name) {
                if inline_value {
                    index += 1;
                    continue;
                }
                if args
                    .get(index + 1)
                    .is_some_and(|next| next != "--" && !next.starts_with("--"))
                {
                    index += 2;
                    continue;
                }
            }
            break;
        }
        out.push(token.clone());
        index += 1;
    }
    out
}

fn token_must_be_subcommand(parent: &str, root_mode: bool, remaining: usize) -> bool {
    match parent {
        "versions" => !root_mode || remaining > 1,
        "workflows" => !root_mode,
        "containers builds" => remaining != 1,
        _ => false,
    }
}

fn validate_subcommand_tokens(args: &[String]) -> Result<(), String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        return Ok(());
    };
    let family = canonical_subcommand_family(cmd);
    let tree = subcommand_tree(family);
    if tree.children.is_empty() {
        return Ok(());
    }
    let root_mode = args
        .iter()
        .any(|token| token == "--root" || token.starts_with("--root="));
    let (value_options, bare_options) = family_option_names(family);
    let pos = subcommand_positional_prefix(&args[1..], &value_options, &bare_options);
    let mut node = &tree;
    let mut parent = family.to_string();
    for (index, raw_token) in pos.iter().enumerate() {
        let token = canonical_subcommand_token(&parent, raw_token, node, root_mode);
        if let Some(child) = node.child(token) {
            parent.push(' ');
            parent.push_str(token);
            node = child;
            continue;
        }
        if node.children.is_empty() {
            return Ok(());
        }
        let remaining = pos.len() - index;
        if node.terminal && !token_must_be_subcommand(&parent, root_mode, remaining) {
            return Ok(());
        }
        let mut valid: Vec<&str> = node
            .children
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        if parent == "versions" && !root_mode {
            valid.retain(|name| *name == "list");
        }
        if valid.is_empty() {
            return Ok(());
        }
        return Err(unknown_subcommand(&parent, raw_token, &valid));
    }
    Ok(())
}

/// USAGE lines for one command: its `  of <cmd>` lines plus their
/// indented continuations.
fn command_usage(cmd: &str) -> Option<String> {
    let mut out = String::new();
    let mut in_block = false;
    for line in USAGE.lines() {
        if let Some(rest) = line.strip_prefix("  of ") {
            in_block = rest.split_whitespace().next() == Some(cmd);
        } else if !(line.starts_with("   ") || (in_block && line.starts_with("  ("))) {
            in_block = false;
        }
        if in_block {
            out.push_str(line);
            out.push('\n');
        }
    }
    (!out.is_empty()).then_some(out)
}

fn print_command_help(cmd: &str) -> Result<(), String> {
    match command_usage(cmd) {
        Some(u) => {
            print!("USAGE:\n{u}");
            if of_local::cli_catalog::is_destructive(cmd) {
                print!(
                    "  --yes  confirm this destructive command (required when stdin is not a \
                     terminal or --json is set)\n"
                );
            }
            Ok(())
        }
        None => Err(unknown_command(cmd)),
    }
}

/// Short error for a mistyped command: a suggestion when one is close,
/// and a pointer to `of --help` instead of dumping the whole usage.
fn unknown_command(cmd: &str) -> String {
    let near = usage_commands()
        .into_iter()
        .map(|c| (edit_distance(cmd, c), c))
        .filter(|(d, c)| *d <= 2.max(c.len() / 4) && *d < c.len())
        .min();
    match near {
        Some((_, c)) => format!(
            "unknown command '{cmd}' — did you mean `of {c}`?\n    run `of --help` to list commands"
        ),
        None => format!("unknown command '{cmd}'\n    run `of --help` to list commands"),
    }
}

fn unknown_subcommand(parent: &str, token: &str, valid: &[&str]) -> String {
    let near = valid
        .iter()
        .map(|candidate| (edit_distance(token, candidate), *candidate))
        .filter(|(distance, candidate)| {
            *distance <= 2.max(candidate.len() / 4) && *distance < candidate.len()
        })
        .min();
    let alternatives = valid.join(", ");
    match near {
        Some((_, candidate)) => format!(
            "unknown {parent} subcommand '{token}' \u{2014} did you mean '{candidate}'?\n    valid {parent} subcommands: {alternatives}"
        ),
        None => format!(
            "unknown {parent} subcommand '{token}'\n    valid {parent} subcommands: {alternatives}"
        ),
    }
}

fn edit_distance(a: &str, b: &str) -> usize {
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

/// Open the root and run one library op. The writer lock inside every
/// op serializes against a live `of serve` — same code path as the
/// management API.
fn direct<T, F>(root: &Path, f: F) -> Result<T, String>
where
    F: FnOnce(&OfLocal) -> Result<T, LocalError>,
{
    let l = OfLocal::open(root).map_err(|e| e.to_string())?;
    f(&l).map_err(|e| e.to_string())
}

/// Host-supervisor status merged into `of status`: the on-disk
/// `<workDir>/host-status.json` written atomically by of-host each
/// converge tick (tenant state, last failure reason, circuit
/// state), without reaching the host control listener. Absent file
/// means the host isn't running (or hasn't ticked yet) — reported
/// explicitly rather than silently omitted.
///
/// In the relocated layout the file lives under the shared-`/tmp`
/// runtime base, whose name another local user can compute and
/// squat while the real base is absent. Validate the base first
/// (`paths_checked`) and never read the file through an unvalidated
/// base: a refusal reports `running: false` with the reason and
/// surfaces nothing from the planted file.
fn host_status_view(root: &Path) -> serde_json::Value {
    let tree = match of_local::sockroot::SockTree::paths_checked(root) {
        Ok(tree) => tree,
        Err(e) => return serde_json::json!({"running": false, "error": e.to_string()}),
    };
    let host_status = tree.work_dir(root).join("host-status.json");
    match std::fs::read(&host_status) {
        Ok(bytes) => serde_json::from_slice::<serde_json::Value>(&bytes)
            .map(|v| serde_json::json!({"running": true, "status": v}))
            .unwrap_or_else(
                |_| serde_json::json!({"running": false, "error": "host-status.json unreadable"}),
            ),
        Err(_) => serde_json::json!({"running": false}),
    }
}

/// `of health` — management /healthz over the unix socket; exit 0
/// iff the control plane reports healthy. Compose healthcheck.
fn cmd_health(root: &Path, json: bool) -> Result<(), String> {
    // Validate the (possibly relocated, shared-/tmp) socket base
    // BEFORE reading the management token, let alone sending it:
    // an unvalidated base may be another local user's squat with a
    // planted listener harvesting the bearer token (#599).
    let sock = of_local::mgmt::socket_path_checked(root).map_err(|e| e.to_string())?;
    let token =
        std::fs::read(of_local::keys::mgmt_token_path(root)).map_err(|e| format!("token: {e}"))?;
    let token = String::from_utf8(token).map_err(|_| "token utf8")?;
    let (status, body) = unix_http(&sock, "GET", "/healthz", Some(&token), None)?;
    if !json {
        print!("{body}");
    }
    if status == 200 {
        if json {
            let value = serde_json::from_str(&body)
                .map_err(|e| format!("healthz returned a non-JSON body: {e}"))?;
            print_json(&value);
        }
        Ok(())
    } else {
        Err(format!("healthz status {status}"))
    }
}

/// `of metrics` — Prometheus text off the mgmt socket (queue
/// dispatcher + renewal counters; empty registry while serve is down).
fn cmd_metrics(root: &Path) -> Result<(), String> {
    // Same checked dial as `of health`: never send the management
    // token to a socket under an unvalidated runtime base (#599).
    let sock = of_local::mgmt::socket_path_checked(root).map_err(|e| e.to_string())?;
    let token =
        std::fs::read(of_local::keys::mgmt_token_path(root)).map_err(|e| format!("token: {e}"))?;
    let token = String::from_utf8(token).map_err(|_| "token utf8")?;
    let (status, body) = unix_http(&sock, "GET", "/v1/metrics", Some(&token), None)?;
    print!("{body}");
    if status == 200 {
        Ok(())
    } else {
        Err(format!("metrics status {status}"))
    }
}

/// `of queue-metrics` — signed `GET /queues/{id}/metrics` on of-sql
/// via the provider's [ofSql] channel (same auth model as the
/// dispatcher). Prints the raw JSON body — backlog split into
/// visible/inFlight/delayed/dead for queue-stall diagnosis.
fn cmd_queue_metrics(root: &Path, queue_id: &str, json: bool) -> Result<(), String> {
    if queue_id.len() != 26
        || !queue_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err("queue id must be 26 [a-z0-9] chars".into());
    }
    let (addr, secret_file) =
        of_local::serve::provider_sql(root).ok_or("of-provider.toml has no [ofSql]")?;
    let secret =
        of_provider::cli::load_cursor_secret(&secret_file).map_err(|e| format!("secret: {e}"))?;
    let base = addr.trim_end_matches('/');
    let authority = base
        .strip_prefix("http://")
        .ok_or("ofSql addr must be http://")?;
    let path_query = format!("/queues/{queue_id}/metrics");
    let signer = of_provider::d1::SqlAuthSigner::new(secret);
    let seq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let auth = signer.sign("GET", &path_query, b"", 1, seq);
    // Bounded I/O — DNS resolve + 5s connect + 10s r/w (diagnostics must never hang).
    let sock_addr = std::net::ToSocketAddrs::to_socket_addrs(&authority)
        .map_err(|e| format!("resolve {authority}: {e}"))?
        .next()
        .ok_or("ofSql addr resolves to nothing")?;
    let mut stream =
        std::net::TcpStream::connect_timeout(&sock_addr, std::time::Duration::from_secs(5))
            .map_err(|e| format!("connect {authority}: {e}"))?;
    use std::io::{Read, Write};
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .and_then(|_| stream.set_write_timeout(Some(std::time::Duration::from_secs(10))))
        .map_err(|e| e.to_string())?;
    let epoch_h = of_provider::d1::SQL_EPOCH_HEADER;
    let seq_h = of_provider::d1::SQL_SEQ_HEADER;
    let auth_h = of_provider::d1::SQL_AUTH_HEADER;
    let req = format!(
        "GET {path_query} HTTP/1.0\r\nhost: {authority}\r\nconnection: close\r\n\
         {epoch_h}: 1\r\n{seq_h}: {seq}\r\n{auth_h}: {auth}\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status != 200 {
        return Err(format!(
            "queue-metrics status {status}: {}",
            sanitize_terminal_text(&body[..body.len().min(200)])
        ));
    }
    if json {
        let value = serde_json::from_str(body)
            .map_err(|e| format!("queue-metrics returned a non-JSON body: {e}"))?;
        print_json(&value);
    } else {
        println!("{}", sanitize_terminal_text(body));
    }
    Ok(())
}

/// `of probe` — liveness for processes without an HTTP endpoint
/// (`--file`: exists + non-empty) or with one (`--url`: 2xx).
/// W3: `of wfop` — operator bridge into the platform wfops channel.
///
/// Resolves the real workerId from LOCAL state and verifies the
/// workflow is declared (local check only), then POSTs `/v1/wfops`
/// on of-host's loopback control listener — the same trust model as
/// `do-snapshot`. W3-r2: NO token is sent — the hop injects
/// `x-of-wfop-token` from the serving spec's map (HMAC'd with the
/// host's in-process pepper); this CLI cannot and must not derive it.
fn cmd_wfop(args: &[String]) -> Result<(), String> {
    use std::io::{Read, Write};
    let root_s = arg(args, "--root").ok_or("--root required")?;
    let root = std::path::Path::new(root_s);
    let worker = arg(args, "--worker").ok_or("--worker required")?;
    let workflow = arg(args, "--workflow").ok_or("--workflow required")?;
    let op = arg(args, "--op").ok_or("--op required")?;
    let tenant = arg(args, "--tenant").unwrap_or("local");
    if !matches!(op, "create" | "get" | "action" | "delete" | "sendEvent") {
        return Err("--op must be create|get|action|delete|sendEvent".into());
    }
    let worker_id = direct(root, |l| l.resolve_worker_id(worker))?;
    let wfs = direct(root, |l| l.workflows(worker))?;
    let decl = wfs
        .iter()
        .find(|w| w.name == workflow)
        .ok_or_else(|| format!("workflow '{workflow}' is not declared on this worker"))?;
    // W7: ops belong to the DEFINING worker — `/v1/wfops` resolves
    // (workerId, name) against `sock-wfops-<definingId>` and the
    // token map keyed under it, so dispatch must carry that id.
    let owning_worker_id = decl
        .service_worker_id
        .clone()
        .unwrap_or_else(|| worker_id.clone());

    // Op body shape mirrors cell-controller/src/wfops.rs — keep the
    // two in lockstep (both feed the same facade contract).
    let mut op_body = serde_json::json!({ "op": op, "workflow": workflow });
    if let Some(id) = arg(args, "--instance") {
        op_body["instanceId"] = serde_json::Value::String(id.to_string());
    }
    if let Some(a) = arg(args, "--action") {
        if !matches!(a, "pause" | "resume" | "restart" | "terminate") {
            return Err("--action must be pause|resume|restart|terminate".into());
        }
        op_body["action"] = serde_json::Value::String(a.to_string());
    }
    if let Some(p) = arg(args, "--params") {
        op_body["params"] = serde_json::from_str(p).map_err(|e| format!("--params json: {e}"))?;
    }
    // W6: sendEvent args — same contract the facade/cell enforce
    // (type charset + serialized payload bound live downstream; the
    // CLI just forwards typed fields).
    if let Some(t) = arg(args, "--event-type") {
        op_body["eventType"] = serde_json::Value::String(t.to_string());
    }
    if let Some(p) = arg(args, "--payload") {
        op_body["payload"] = serde_json::from_str(p).map_err(|e| format!("--payload json: {e}"))?;
    }
    let body = serde_json::json!({
        "tenantId": tenant,
        "workerId": owning_worker_id,
        "op": op_body,
    })
    .to_string();

    // controlListen from config/of-host.toml (minimal line parse —
    // same convention as cmd_do_admin above).
    let text = std::fs::read_to_string(root.join("config").join("of-host.toml"))
        .map_err(|e| format!("read of-host.toml: {e}"))?;
    let mut base: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("controlListen") {
            let v = rest
                .trim_start_matches([' ', '='])
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"');
            if !v.is_empty() {
                base = Some(v.to_string());
            }
        }
    }
    let base = base.ok_or("of-host.toml has no controlListen")?;

    let mut stream = std::net::TcpStream::connect(&base).map_err(|e| format!("connect: {e}"))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(60)))
        .map_err(|e| e.to_string())?;
    let req = format!(
        "POST /v1/wfops HTTP/1.0\r\nhost: {base}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf);
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body_out = text.split("\r\n\r\n").nth(1).unwrap_or("");
    println!("{}", sanitize_terminal_text(body_out));
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!(
            "wfop status {status}: {}",
            sanitize_terminal_text(body_out)
        ))
    }
}

fn cmd_probe(args: &[String]) -> Result<(), String> {
    let json = json_mode(args);
    if let Some(raw_url) = arg(args, "--url") {
        let url = raw_url
            .strip_prefix("http://")
            .ok_or("probe supports http:// only")?;
        let (authority, path) = url
            .split_once('/')
            .map(|(a, p)| (a, format!("/{p}")))
            .unwrap_or((url, "/".to_string()));
        use std::io::{Read, Write};
        let mut stream =
            std::net::TcpStream::connect(authority).map_err(|e| format!("connect: {e}"))?;
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .map_err(|e| e.to_string())?;
        let req = format!("GET {path} HTTP/1.0\r\nhost: {authority}\r\n\r\n");
        stream
            .write_all(req.as_bytes())
            .map_err(|e| e.to_string())?;
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&buf);
        let status: u16 = text
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if (200..300).contains(&status) {
            if json {
                print_json(&serde_json::json!({"url": raw_url, "status": status}));
            }
            return Ok(());
        }
        return Err(format!("probe status {status}"));
    }
    if let Some(path) = arg(args, "--file") {
        let meta = std::fs::metadata(path).map_err(|e| format!("file: {e}"))?;
        if meta.len() == 0 {
            return Err("file empty".into());
        }
        if json {
            print_json(&serde_json::json!({"file": path, "bytes": meta.len()}));
        }
        return Ok(());
    }
    // D8: provider liveness — every listener socket under the dir
    // must accept a unix connection (protocol handshake is the
    // provider's own auth layer; connect-accept proves the listener).
    if let Some(dir) = arg(args, "--dir-sockets") {
        use std::os::unix::net::UnixStream;
        let entries = std::fs::read_dir(dir).map_err(|e| format!("dir: {e}"))?;
        let mut count = 0;
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) == Some("sock") {
                UnixStream::connect(&p).map_err(|e| format!("connect {}: {e}", p.display()))?;
                count += 1;
            }
        }
        // Zero listeners is unhealthy — the provider has not adopted
        // any tenant yet (desired empty or reconcile broken).
        if count == 0 {
            return Err("no listener sockets".into());
        }
        if json {
            print_json(&serde_json::json!({"dir": dir, "listeners": count}));
        }
        return Ok(());
    }
    Err("probe requires --url | --file | --dir-sockets".into())
}

/// Minimal unix-socket HTTP/1.1 client (sync — CLI ops are one-shot).
fn unix_http(
    sock: &Path,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<serde_json::Value>,
) -> Result<(u16, String), String> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    let mut req = format!("{method} {path} HTTP/1.1\r\nhost: of\r\nconnection: close\r\n");
    if let Some(t) = token {
        req.push_str(&format!("authorization: Bearer {t}\r\n"));
    }
    let body = body.map(|b| serde_json::to_string(&b).unwrap_or_default());
    if let Some(b) = &body {
        req.push_str(&format!(
            "content-type: application/json\r\ncontent-length: {}\r\n",
            b.len()
        ));
    }
    req.push_str("\r\n");
    if let Some(b) = body {
        req.push_str(&b);
    }
    let mut stream = UnixStream::connect(sock).map_err(|e| format!("socket: {e}"))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Ok((status, body.to_string()))
}

fn cmd_init(args: &[String]) -> Result<(), String> {
    let root = root_of(args)?;
    if args.iter().any(|a| a == DEV_ALLOW_SAME_DEVICE_DURABILITY) {
        eprintln!(
            "WARNING: {DEV_ALLOW_SAME_DEVICE_DURABILITY}: of-sql will allow fs persistence on the \
             same device as dbRoot — DEV/CI ONLY, durability is NOT guaranteed (no disaster recovery)"
        );
    }
    let reconfigure = args.iter().any(|a| a == "--reconfigure");
    let cell = arg(args, "--cell").unwrap_or("local");
    let tenant = arg(args, "--tenant").unwrap_or("local");
    // D6: facade dist defaults to the image-baked copy; --facade-dist
    // overrides for bare-metal installs.
    let facade_dist = arg(args, "--facade-dist").map(PathBuf::from).or_else(|| {
        let baked = PathBuf::from("/usr/share/of/facade");
        baked.join("manifest.json").is_file().then_some(baked)
    });
    // D5: mode derives from the workerd binary identity — `of-stub-
    // workerd --version` prints its marker; anything else is treated
    // as a real workerd. --mode may pin the choice but must AGREE
    // with detection (mismatch fails closed, never silently stub).
    let workerd = arg(args, "--workerd").map(PathBuf::from);
    let detected = detect_workerd_kind(workerd.as_deref());
    let mode = match arg(args, "--mode") {
        Some(m) => {
            if m != "capnp" && m != "stub" {
                return Err("--mode must be capnp|stub".into());
            }
            match (m, detected) {
                ("stub", WorkerdKind::Real) => {
                    return Err("--mode stub but workerd is not of-stub-workerd".into());
                }
                ("capnp", WorkerdKind::Stub) => {
                    return Err("--mode capnp but workerd IS of-stub-workerd".into());
                }
                _ => m.to_string(),
            }
        }
        None => match detected {
            WorkerdKind::Stub => "stub".to_string(),
            _ => "capnp".to_string(),
        },
    };
    // T24/K2: a missing/unrunnable workerd must fail HERE — writing a
    // config that points at a nonexistent binary turns "no runtime"
    // into a fake-successful init (compose WORKERD_SOURCE=none relied
    // on this surfacing). Explicit --workerd → the file must exist AND
    // exec; the mode's default path → must exist.
    let resolved_workerd = workerd.clone().unwrap_or_else(|| {
        PathBuf::from(if mode == "stub" {
            "/usr/local/bin/of-stub-workerd"
        } else {
            "/usr/local/bin/workerd"
        })
    });
    if workerd.is_some() && matches!(detected, WorkerdKind::Unknown) {
        return Err(format!(
            "workerd at {} is missing or not executable — install a real workerd there or pass a valid --workerd",
            resolved_workerd.display()
        ));
    }
    if workerd.is_none() && !resolved_workerd.is_file() {
        return Err(format!(
            "no workerd found at the {} default {} — pass --workerd <path>",
            mode,
            resolved_workerd.display()
        ));
    }
    // D7: already-initialized root → compare the would-be config.
    // Identical → no-op; different → fail with the changed field
    // names (never values/secrets); --reconfigure rewrites config/ only.
    let initialized =
        root.join("keys/trusted.json").is_file() && root.join("state/state.json").is_file();
    if initialized {
        let l = OfLocal::open(&root).map_err(|e| e.to_string())?;
        let key = l.trusted_key().map_err(|e| e.to_string())?;
        let diff = config_diff(&root, &key, &mode, args)?;
        if diff.is_empty() {
            println!("{} already initialized; config unchanged", root.display());
            return Ok(());
        }
        if !reconfigure {
            return Err(format!(
                "already initialized; config differs on: {} — pass --reconfigure to rewrite config/ (keys/state untouched)",
                diff.join(", ")
            ));
        }
        write_configs(
            &of_local::layout::config_dir(&root),
            &root,
            &key,
            &mode,
            args,
        )?;
        println!(
            "reconfigured {} (changed: {})",
            root.display(),
            diff.join(", ")
        );
        return Ok(());
    }
    let report = OfLocal::init(
        &root,
        &InitParams {
            cell_id: cell.to_string(),
            tenant_id: tenant.to_string(),
            facade_manifest: facade_dist.as_ref().map(|d| d.join("manifest.json")),
            facade_dist_root: facade_dist.clone(),
            max_versions_per_worker: None,
        },
    )
    .map_err(|e| e.to_string())?;
    write_configs(
        &of_local::layout::config_dir(&root),
        &root,
        &report.trusted_key,
        &mode,
        args,
    )?;
    let token_path = of_local::keys::mgmt_token_path(&root);
    println!(
        "initialized {}\ntrustedKey = {}",
        root.display(),
        serde_json::to_string(&serde_json::json!({
            "keyId": report.trusted_key.key_id,
            "publicKey": report.trusted_key.public_key,
        }))
        .unwrap_or_default()
    );
    println!(
        "mgmt token: {} (0600, required by `of` ops via serve)",
        token_path.display()
    );
    println!(
        "configs: {}/config/of-host.toml, of-provider.toml, of-sql.toml",
        root.display()
    );
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkerdKind {
    Stub,
    Real,
    /// Binary absent/unprobeable — treated as real (capnp); a bad
    /// path still fails later at host launch, init records intent.
    Unknown,
}

/// `workerd --version` → identity. of-stub-workerd prints its marker;
/// a real workerd prints `workerd <ver>`; unreadable → Unknown.
fn detect_workerd_kind(workerd: Option<&Path>) -> WorkerdKind {
    let Some(bin) = workerd else {
        // No explicit path: a baked stub is the only stub we can be
        // sure of by name — keep the old default heuristic.
        return WorkerdKind::Unknown;
    };
    match std::process::Command::new(bin).arg("--version").output() {
        Ok(out) => {
            let text: String = String::from_utf8_lossy(&out.stdout).into_owned()
                + &String::from_utf8_lossy(&out.stderr);
            if text.contains("of-stub-workerd") {
                WorkerdKind::Stub
            } else {
                WorkerdKind::Real
            }
        }
        Err(_) => WorkerdKind::Unknown,
    }
}

/// Render prospective configs and diff field NAMES that changed vs
/// `root/config/*.toml` — secrets never appear (configs hold none).
/// The prospective configs are rendered in memory: the previous
/// implementation wrote them to a predictable
/// `$TMPDIR/of-cfg-diff-<pid>` directory and read them back, so a
/// local attacker who pre-created (or symlinked) that directory
/// controlled the diff input and the field names printed to the
/// operator terminal (#862). Rendering in memory removes the shared
/// temp directory entirely: there is nothing to squat, symlink or
/// clean up.
fn config_diff(
    root: &Path,
    key: &snapshot_protocol::TrustedKey,
    mode: &str,
    args: &[String],
) -> Result<Vec<String>, String> {
    let rendered = render_configs(root, key, mode, args)?;
    let mut changed = Vec::new();
    // Include of-sql.toml: a dev-only exemption change
    // (--dev-allow-same-device-durability) is a config change too, so
    // an upgraded root gets a clear --reconfigure hint instead of a
    // silent no-op that leaves of-sql refusing to boot.
    for (name, new) in &rendered {
        let old = std::fs::read_to_string(of_local::layout::config_dir(root).join(name))
            .unwrap_or_default();
        if new != &old {
            // Report the differing top-level keys (names only). Only
            // bare TOML-key characters are reported: anything else in
            // an on-disk config (control characters, quotes, spaces)
            // must never reach the terminal unsanitized.
            for line in new.lines().chain(old.lines()) {
                if let Some((k, _)) = line.split_once('=') {
                    let k = k.trim();
                    if !k.is_empty()
                        && k.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.'
                        })
                        && !changed.iter().any(|c| c == k)
                        && field_changed(new, &old, k)
                    {
                        changed.push(k.to_string());
                    }
                }
            }
            if changed.is_empty() {
                changed.push(format!("{name} (whitespace/comments)"));
            } else {
                changed.push(name.to_string());
            }
        }
    }
    Ok(changed)
}

fn field_changed(new: &str, old: &str, key: &str) -> bool {
    let get = |s: &str| {
        s.lines()
            .find(|l| {
                l.split_once('=')
                    .map(|(k, _)| k.trim() == key)
                    .unwrap_or(false)
            })
            .map(str::to_string)
    };
    get(new) != get(old)
}

/// Render the three service configs from the SAME templates as
/// examples/standalone-*.toml (T16) — `include_str!` makes the
/// examples and generated configs a single source of truth;
/// placeholders `__OF_*__` are substituted here. Returns the
/// rendered documents in file order without writing them anywhere;
/// [`write_configs`] persists them and [`config_diff`] compares
/// them in memory. As before, rendering also performs the socket
/// tree preparation the children rely on (`SockTree::resolve` plus
/// the secure socket directories below).
fn render_configs(
    root: &Path,
    key: &snapshot_protocol::TrustedKey,
    mode: &str,
    args: &[String],
) -> Result<Vec<(&'static str, String)>, String> {
    const HOST_T: &str = include_str!("../../../examples/standalone-of-host.toml");
    const PROVIDER_T: &str = include_str!("../../../examples/standalone-of-provider.toml");
    const SQL_T: &str = include_str!("../../../examples/standalone-of-sql.toml");
    // T34e evolved: unix socket paths under this root must fit the
    // AF_UNIX budget. When they cannot, the socket-bearing trees
    // (host workDir, provider listenerDir, mgmt socket, container
    // agent sockets) relocate to a short per-user runtime base —
    // sockets are IPC ephemera, never state. `resolve` validates the
    // base and fails closed if even relocation cannot carry the
    // tenant id.
    let tenant = arg(args, "--tenant").unwrap_or("local");
    let tree = of_local::sockroot::SockTree::resolve(root, tenant).map_err(|e| e.to_string())?;
    if let Some(base) = tree.runtime_base() {
        eprintln!(
            "init: root is too deep for AF_UNIX sockets — runtime sockets relocate to {}",
            base.display()
        );
    }
    // The relocated dirs are not part of the root layout init
    // creates, so render-time creation is the only guarantee they
    // exist before the children need them.
    let mut sock_dirs = vec![
        tree.work_dir(root),
        tree.listeners_dir(root),
        tree.mgmt_sock_dir(root),
    ];
    if args.iter().any(|a| a == "--enable-containers") {
        sock_dirs.push(tree.container_agent_sock_dir(root));
    }
    for dir in sock_dirs {
        of_securefs::ensure_secure_dir(&dir).map_err(|e| e.to_string())?;
    }
    if tree.relocated() {
        // The pinned geoip MMDB cache lives in the root (not the
        // runtime base) so system /tmp cleaners cannot force a
        // re-download — pre-create its parent for the downloader.
        let geoip = root.join("cache/geoip");
        of_securefs::ensure_secure_dir(&geoip).map_err(|e| e.to_string())?;
    }
    let root_s = root
        .canonicalize()
        .unwrap_or_else(|_| root.to_path_buf())
        .display()
        .to_string();
    let workerd = arg(args, "--workerd").unwrap_or(if mode == "stub" {
        "/usr/local/bin/of-stub-workerd"
    } else {
        "/usr/local/bin/workerd"
    });
    let listen = arg(args, "--ingress-listen").unwrap_or("127.0.0.1:8080");
    let control = arg(args, "--control-listen").unwrap_or("127.0.0.1:9091");
    // B12: dedicated /metrics ports — loopback by default; compose
    // passes 0.0.0.0 so the optional monitoring profile can scrape
    // (the ports are never published to the host).
    let metrics = arg(args, "--metrics-listen").unwrap_or("127.0.0.1:9494");
    let provider_metrics = arg(args, "--provider-metrics-listen").unwrap_or("127.0.0.1:9493");
    let containers_enabled = args.iter().any(|a| a == "--enable-containers");
    let container_image = arg(args, "--container-egress-interceptor-image");
    let container_render_config = match (containers_enabled, container_image) {
        (true, Some(image)) => {
            if !of_config::valid_digest_image_reference(image) {
                return Err(
                    "--container-egress-interceptor-image must be digest pinned".to_string()
                );
            }
            format!(
                "containerAgentDir = \"{agent_sock}\"\ncontainerAgentDescriptorDir = \"{root}/container-agent/descriptors\"\ncontainerAgentSecretDir = \"{root}/container-agent/secrets\"\ncontainerRegistryCredentialsFile = \"{root}/render-inputs/container-registry-credentials.json\"\ncontainerAgentRegistryCredentialDir = \"{root}/container-agent/registry-credentials\"\ncontainerEgressInterceptorImage = \"{image}\"\n",
                agent_sock = tree.container_agent_sock_dir(root).display(),
                root = root_s,
                image = image,
            )
        }
        (true, None) => {
            return Err(
                "--enable-containers requires --container-egress-interceptor-image".to_string(),
            );
        }
        (false, Some(_)) => {
            return Err(
                "--container-egress-interceptor-image requires --enable-containers".to_string(),
            );
        }
        (false, None) => "# containers disabled; pass --enable-containers to of init\n".to_string(),
    };
    // Sockets are IPC ephemera — when the root is too deep they
    // relocate as one tree; data paths below keep `root_s` either way.
    let workdir_s = tree.work_dir(root).display().to_string();
    let listener_s = tree.listeners_dir(root).display().to_string();
    // The geoip MMDB is a re-downloadable 100MB cache: when workDir
    // relocates into the runtime base its default would follow it
    // into `/tmp` (re-fetched after every cleanup), so pin it back
    // under the root's cache dir explicitly. Un-relocated renders
    // keep the template default — byte-identical to before.
    let geoip_mmdb = match tree.runtime_base() {
        Some(_) => format!("mmdbPath = \"{root_s}/cache/geoip/Merged-IP.mmdb\""),
        None => "# mmdbPath defaults to <workDir>/geoip/Merged-IP.mmdb".to_string(),
    };
    let mut host = HOST_T
        .replace("__OF_CONTAINER_RENDER_CONFIG__", &container_render_config)
        .replace("__OF_WORKDIR__", &workdir_s)
        .replace("__OF_GEOIP_MMDB__", &geoip_mmdb)
        .replace("__OF_ROOT__", &root_s)
        .replace("__WORKERD__", workerd)
        .replace("__OF_LISTEN__", listen)
        .replace("__OF_CONTROL__", control)
        .replace("__OF_METRICS__", metrics)
        .replace("__OF_KEY_ID__", &key.key_id)
        .replace("__OF_PUBKEY__", &key.public_key)
        .replace("__OF_CELL__", arg(args, "--cell").unwrap_or("local"))
        .replace("__OF_TENANT__", arg(args, "--tenant").unwrap_or("local"))
        // T25/L13: the binding-backend address is the provider's
        // per-tenant listener socket — derived through the SAME
        // `of_securefs::socket_path` helper the provider binds with,
        // so host render and provider bind can never disagree.
        .replace("__OF_BACKEND_SOCK__", &{
            let tenant = arg(args, "--tenant").unwrap_or("local");
            of_securefs::socket_path(&tree.listeners_dir(root), tenant)
                .display()
                .to_string()
        });
    if mode == "stub" {
        // StubJson ignores the capnp-only fields; keep the file valid
        // by flipping just the mode (fields remain, unused).
        host = host.replacen("mode = \"capnp\"", "mode = \"stub\"", 1);
    }
    let provider = PROVIDER_T
        .replace("__OF_LISTENERDIR__", &listener_s)
        .replace("__OF_ROOT__", &root_s)
        .replace("__OF_KEY_ID__", &key.key_id)
        .replace("__OF_PUBKEY__", &key.public_key)
        .replace("__OF_CELL__", arg(args, "--cell").unwrap_or("local"))
        .replace("__OF_TENANT__", arg(args, "--tenant").unwrap_or("local"))
        .replace("__OF_PROVIDER_METRICS__", provider_metrics)
        .replace(
            "__OF_SQL_ADDR__",
            arg(args, "--of-sql-addr").unwrap_or("http://of-sql:8090"),
        );
    let sql = SQL_T
        .replace("__OF_ROOT__", &root_s)
        .replace(
            "__OF_SQL_LISTEN__",
            arg(args, "--of-sql-listen").unwrap_or("0.0.0.0:8090"),
        )
        .replace(
            "__OF_SQL_METRICS__",
            arg(args, "--of-sql-metrics-listen").unwrap_or("127.0.0.1:9492"),
        );
    // Dev-only: the standalone compose quick start (and CI) puts the
    // object store next to the db on one device, which the fail-closed
    // durability guard rejects. The exemption is opt-in per init.
    let sql = if args.iter().any(|a| a == DEV_ALLOW_SAME_DEVICE_DURABILITY) {
        of_local::templates::dev_allow_same_device_durability(&sql)
    } else {
        sql
    };
    Ok(vec![
        ("of-host.toml", host),
        ("of-provider.toml", provider),
        ("of-sql.toml", sql),
    ])
}

/// Render the service configs (see [`render_configs`]) and write
/// them into `out_dir`.
fn write_configs(
    out_dir: &Path,
    root: &Path,
    key: &snapshot_protocol::TrustedKey,
    mode: &str,
    args: &[String],
) -> Result<(), String> {
    let rendered = render_configs(root, key, mode, args)?;
    std::fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    for (name, doc) in rendered {
        of_securefs::atomic_write(&out_dir.join(name), doc.as_bytes(), 0o600)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// `--mgmt-tcp-listen <addr> --mgmt-tcp-token-file <path>` → the
/// optional TCP management listener (A2). The token file is REQUIRED
/// when the listener is enabled — there is no default credential.
fn mgmt_tcp(args: &[String]) -> Result<Option<of_local::serve::MgmtTcpOptions>, String> {
    let Some(listen) = arg(args, "--mgmt-tcp-listen") else {
        return Ok(None);
    };
    let addr: std::net::SocketAddr = listen
        .parse()
        .map_err(|_| "--mgmt-tcp-listen must be host:port".to_string())?;
    let token_file = arg(args, "--mgmt-tcp-token-file")
        .ok_or("--mgmt-tcp-listen requires --mgmt-tcp-token-file <path>")?;
    Ok(Some(of_local::serve::MgmtTcpOptions {
        listen: addr,
        token_file: PathBuf::from(token_file),
    }))
}

/// `of doctor` — diagnostics. Human output prints one line per
/// check (`[status] id — detail` + hint); `--json` emits the stable
/// `{root, ok, checks[]}` report. Exit non-zero on any fail, and on
/// any action under --strict.
async fn cmd_doctor(args: &[String]) -> Result<(), String> {
    let explicit_root = arg(args, "--root");
    let default_root = std::path::Path::new(".of");
    let standalone = explicit_root.is_some() || default_root.exists();
    let report = if standalone {
        let root = std::path::Path::new(explicit_root.unwrap_or(".of"));
        let project_dir = std::env::current_dir().map_err(|e| e.to_string())?;
        of_local::doctor::run_with_env(root, &project_dir, arg(args, "--env"))
    } else {
        let config_path = plane_config_path()?;
        of_local::doctor::run_control_plane(&config_path, None).await
    };
    let strict = args.iter().any(|a| a == "--strict");
    let ok = report.passing(strict);
    if args.iter().any(|a| a == "--json") {
        let mut out = serde_json::to_value(&report).unwrap_or_default();
        out["ok"] = serde_json::Value::Bool(ok);
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        for c in &report.checks {
            println!("[{}] {} — {}", c.status, c.id, c.detail);
            if let Some(h) = &c.hint {
                println!("        hint: {h}");
            }
            if let Some(d) = &c.docs {
                println!("        docs: {d}");
            }
        }
    }
    if ok {
        Ok(())
    } else {
        Err("doctor: one or more checks failed".into())
    }
}

/// `of logs` — read-only tail of the host log hub for ONE worker
/// (name or workerId). The cursor lives on the wire as
/// `(bootId, nextSeq)`; `--follow` polls until Ctrl+C.
async fn cmd_logs(args: &[String]) -> Result<(), String> {
    if arg(args, "--root").is_none() {
        return cmd_logs_plane(args).await;
    }
    let root_s = arg(args, "--root").ok_or("--root required")?;
    let root = std::path::Path::new(root_s);
    let pos = positional(args);
    let worker = pos.first().ok_or("worker name|workerId required")?;
    let level = arg(args, "--level").map(String::from);
    if let Some(l) = &level {
        if !matches!(
            l.as_str(),
            "debug" | "info" | "log" | "warn" | "error" | "platform"
        ) {
            return Err("--level must be debug|info|log|warn|error|platform".into());
        }
    }
    let cutoff = arg(args, "--since")
        .map(|s| {
            let ms = of_local::logtail::parse_since(s).map_err(|e| e.to_string())?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            Ok::<i64, String>(now - ms)
        })
        .transpose()?
        .unwrap_or(i64::MIN);
    let worker_id = direct(root, |l| l.resolve_worker_id(worker))?;
    let base = of_local::logtail::control_listen_addr(root)
        .map_err(|_| "of-host.toml has no controlListen".to_string())?;
    let opts = of_local::logtail::LogsOpts {
        follow: args.iter().any(|a| a == "--follow"),
        json: args.iter().any(|a| a == "--json"),
        level,
        since_ms: cutoff,
        color: false,
        ..Default::default()
    };
    let mut out = std::io::stdout().lock();
    of_local::logtail::logs_run(&mut out, &base, &worker_id, &opts).map_err(|e| e.to_string())
}

/// `of check [--env <name>] [--var K:V]… [--tag <t>] <worker_dir>` —
/// offline "can this deploy" gate: same normalization/pack/desired
/// validation a real deploy runs, nothing written, no state needed.
/// Exit 0 + JSON report on pass; typed error on any deploy-blocking
/// violation. Unverifiable-offline checks (service-binding targets,
/// secret values, cell capabilities) stay server-side.
fn cmd_check(args: &[String]) -> Result<(), String> {
    cmd_check_as(args, OfflineValidationMode::Check)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OfflineValidationMode {
    Check,
    Build,
}

impl OfflineValidationMode {
    fn command(self) -> &'static str {
        match self {
            Self::Check => "of check",
            Self::Build => "of build",
        }
    }

    fn report_mode(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Build => "build",
        }
    }

    fn success_label(self) -> &'static str {
        match self {
            Self::Check => "validation passed",
            Self::Build => "build passed",
        }
    }

    fn artifact_location(self) -> &'static str {
        match self {
            Self::Check => "none",
            Self::Build => "memory",
        }
    }
}

/// vite-plugin projects: run the project build and swap the worker
/// dir for the emitted-config output root (`{dist,build}/`); anything
/// else passes through unchanged. Applies to check/build/deploy —
/// the vite build output IS the production artifact. Framework
/// adapters whose build output is missing (opennext, astro, remix
/// shims) get their `build` script run first, as `of dev` does.
fn vite_prepare_dir(
    dir: String,
    env_name: Option<&str>,
    sandbox: of_local::ConfigSandbox,
) -> Result<String, String> {
    let path = std::path::Path::new(&dir);
    match of_local::viteproj::prepare(path) {
        Ok(Some(out)) => {
            eprintln!("of: vite project — built, consuming emitted output");
            Ok(out.to_string_lossy().into_owned())
        }
        Ok(None) => {
            // wrangler `[build] command` custom builds run before
            // deploy exactly like the vite build does — the output is
            // already where `main` expects it, so the dir passes
            // through unchanged.
            match of_local::custombuild::prepare(path) {
                Ok(true) => eprintln!("of: custom build ran ([build] command)"),
                Ok(false) => {
                    of_local::viteproj::build_if_output_missing_for(path, env_name, sandbox, "of")
                        .map_err(|e| e.to_string())?;
                }
                Err(e) => return Err(e.to_string()),
            }
            Ok(dir)
        }
        Err(e) => Err(e.to_string()),
    }
}

fn cmd_check_as(args: &[String], mode: OfflineValidationMode) -> Result<(), String> {
    use of_local::worker_pkg::DeployOverrides;
    let pos = positional(args);
    let worker_dir = worker_dir_arg(&pos, mode.command())?;
    let sandbox = config_sandbox(args)?;
    let dir = vite_prepare_dir(worker_dir, arg(args, "--env"), sandbox)?;
    let dir = &dir;
    let overrides = DeployOverrides {
        env_name: arg(args, "--env").map(String::from),
        vars: collect_vars(args)?,
        tag: arg(args, "--tag").map(String::from),
        config_sandbox: sandbox,
        ..Default::default()
    };
    let report =
        of_local::check::check_worker(Path::new(dir), &overrides).map_err(|e| e.to_string())?;
    if args.iter().any(|a| a == "--json") {
        let mut value = serde_json::to_value(&report).map_err(|e| e.to_string())?;
        let object = value
            .as_object_mut()
            .ok_or("internal error: check report is not a JSON object")?;
        object.insert("mode".into(), mode.report_mode().into());
        object.insert("artifactWritten".into(), false.into());
        object.insert("artifactLocation".into(), mode.artifact_location().into());
        println!(
            "{}",
            serde_json::to_string_pretty(&value).unwrap_or_default()
        );
        return Ok(());
    }
    let files = if report.files == 1 { "file" } else { "files" };
    println!(
        "✓ {} {} ({} {files})",
        report.name,
        mode.success_label(),
        report.files
    );
    println!("  checked: configuration, bundle assembly, bindings, and desired-state validation");
    match mode {
        OfflineValidationMode::Check => {
            println!("  artifact: none (validation-only; no artifact file written)")
        }
        OfflineValidationMode::Build => {
            let byte_unit = if report.bundle_bytes == 1 {
                "byte"
            } else {
                "bytes"
            };
            println!(
                "  artifact: bundle digest {} ({} {byte_unit}); in-memory only, no artifact file written",
                report.bundle_digest, report.bundle_bytes
            );
        }
    }
    if !report.bindings.is_empty() {
        println!("bindings:");
        for b in &report.bindings {
            let (kind, name) = b.split_once(':').unwrap_or(("", b));
            println!("  {kind:<16} {name}");
        }
    }
    Ok(())
}

/// `of build` shares the offline validation pipeline with `of check`, but its
/// report centers on the in-memory bundle it assembled: no artifact file is
/// written unless an explicit artifact format is requested. Artifact
/// publication is limited to the `openflare-artifact` contract so a typoed
/// format never silently turns into a different build mode.
fn cmd_build(args: &[String]) -> Result<(), String> {
    match arg(args, "--format") {
        None => {
            if arg(args, "--output").is_some() {
                return Err("--output requires --format openflare-artifact".into());
            }
            cmd_check_as(args, OfflineValidationMode::Build)
        }
        Some(of_local::artifact::ARTIFACT_FORMAT) => cmd_build_openflare_artifact(args),
        Some(other) => Err(format!(
            "unknown build format '{other}' (supported: openflare-artifact)"
        )),
    }
}

fn cmd_build_openflare_artifact(args: &[String]) -> Result<(), String> {
    use of_local::worker_pkg::DeployOverrides;
    if args.iter().any(|a| a == "--preview") {
        return Err("openflare-artifact does not support --preview".into());
    }
    if arg(args, "--secrets-file").is_some() {
        return Err(
            "openflare-artifact never accepts secret values; secret bindings are deploy-time references"
                .into(),
        );
    }
    let output = arg(args, "--output")
        .filter(|v| !v.is_empty())
        .ok_or("--output <dir> required for --format openflare-artifact")?;
    let pos = positional(args);
    let worker_dir = worker_dir_arg(&pos, "of build")?;
    let sandbox = config_sandbox(args)?;
    let dir = vite_prepare_dir(worker_dir, arg(args, "--env"), sandbox)?;
    let dir = &dir;
    let overrides = DeployOverrides {
        name: arg(args, "--name").map(String::from),
        env_name: arg(args, "--env").map(String::from),
        vars: collect_vars(args)?,
        tag: arg(args, "--tag").map(String::from),
        config_sandbox: sandbox,
        ..Default::default()
    };
    let report = of_local::artifact::build_openflare_artifact(
        Path::new(dir),
        Path::new(output),
        &overrides,
    )?;
    println!(
        "{}",
        serde_json::to_string_pretty(&report).unwrap_or_default()
    );
    Ok(())
}

fn count_logical_binding_entries(bindings: &serde_json::Value) -> usize {
    let mut count = 0;
    for key in [
        "kv",
        "r2",
        "d1",
        "queue",
        "k2",
        "sendEmail",
        "secretsStore",
        "pg",
        "hyperdrive",
        "ratelimit",
        "service",
        "assets",
        "vectorize",
        "flagship",
        "analyticsEngine",
    ] {
        if let Some(map) = bindings.get(key).and_then(|value| value.as_object()) {
            count += map.len();
        }
    }
    for key in ["workerLoaders", "unsafeEvals", "images", "browser"] {
        if let Some(rows) = bindings.get(key).and_then(|v| v.as_array()) {
            count += rows.len();
        }
    }
    count
}

fn artifact_verify_json(manifest: &of_local::artifact::ArtifactManifest) -> serde_json::Value {
    let assets = manifest.assets.as_ref().map(|assets| {
        serde_json::json!({
            "manifestSha256": assets.manifest.sha256,
            "manifestSize": assets.manifest.size,
            "fileCount": assets.manifest.files,
            "objectCount": assets.objects.len(),
            "objectBytes": assets.objects.iter().map(|object| object.size).sum::<u64>(),
        })
    });
    serde_json::json!({
        "ok": true,
        "format": manifest.format,
        "schemaVersion": manifest.schema_version,
        "artifactDigest": manifest.integrity.artifact,
        "worker": {
            "name": manifest.worker.name,
            "tag": manifest.worker.tag,
        },
        "producer": {
            "tool": manifest.producer.tool,
            "version": manifest.producer.version,
            "crateVersion": manifest.producer.crate_version,
            "revision": manifest.producer.revision,
        },
        "compatibility": {
            "date": manifest.compatibility.date,
            "flags": manifest.compatibility.flags,
        },
        "mainModule": manifest.main_module,
        "bundle": {
            "digest": manifest.bundle.digest,
            "sha256": manifest.bundle.sha256,
            "size": manifest.bundle.size,
        },
        "modules": {
            "moduleCount": manifest.modules.len(),
            "moduleBytes": manifest.modules.iter().map(|module| module.size).sum::<u64>(),
        },
        "deployment": {
            "varCount": manifest.deployment.vars.len(),
            "secretBindingCount": manifest.deployment.secret_bindings.len(),
            "resourceBindingCount": count_logical_binding_entries(&manifest.deployment.bindings)
                + manifest.deployment.durable_object_bindings.len()
                + usize::from(manifest.assets.is_some()),
            "cronCount": manifest.deployment.crons.len(),
            "queueConsumerCount": manifest.deployment.queue_consumers.len(),
            "tailConsumerCount": manifest.deployment.tail_consumers.len(),
            "streamingTailConsumerCount": manifest.deployment.streaming_tail_consumers.len(),
            "hasVersionMetadata": manifest.deployment.version_metadata.is_some(),
            "assetsRouting": manifest.deployment.assets_routing,
            "assetsRunWorkerFirstRuleCount": manifest.deployment.assets_run_worker_first.len(),
        },
        "assets": assets,
    })
}

/// Verifier errors can mention attacker-controlled artifact path segments.
/// Keep admission failures single-line and bounded without hiding whether
/// verification failed: control characters are escaped and very long detail
/// is truncated. No artifact content is ever included here.
fn concise_safe_verify_error(error: &str) -> String {
    const MAX_ERROR_BYTES: usize = 400;
    let mut out = String::new();
    let mut truncated = false;
    for ch in error.chars() {
        let piece = match ch {
            '\n' => "\\n".to_string(),
            '\r' => "\\r".to_string(),
            '\t' => "\\t".to_string(),
            c if c.is_control() => format!("\\u{{{:x}}}", c as u32),
            c => c.to_string(),
        };
        if out.len() + piece.len() > MAX_ERROR_BYTES {
            truncated = true;
            break;
        }
        out.push_str(&piece);
    }
    if truncated {
        out.push('…');
    }
    out
}

fn cmd_artifact(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("verify") => cmd_artifact_verify(&args[1..]),
        _ => Err("usage: of artifact verify [--json] <artifact-dir>".into()),
    }
}

/// Trusted-side artifact admission check. The default output is deliberately
/// only a small key=value digest summary; `--json` adds machine-readable
/// counts and digests but never prints the raw manifest, module source, vars,
/// binding names, or asset paths.
fn cmd_artifact_verify(args: &[String]) -> Result<(), String> {
    let usage = "usage: of artifact verify [--json] <artifact-dir>";
    let mut json = false;
    let mut dir: Option<&str> = None;
    let mut positional_only = false;
    for arg in args {
        if !positional_only && arg == "--" {
            positional_only = true;
            continue;
        }
        if !positional_only && arg == "--json" {
            if json {
                return Err(format!("duplicate --json; {usage}"));
            }
            json = true;
            continue;
        }
        if !positional_only && arg.starts_with('-') {
            return Err(format!("unknown artifact verify option; {usage}"));
        }
        if dir.is_some() {
            return Err(format!("too many artifact directories; {usage}"));
        }
        dir = Some(arg);
    }
    let dir = dir.ok_or_else(|| usage.to_string())?;
    let manifest = of_local::artifact::verify_openflare_artifact(Path::new(dir))
        .map_err(|error| concise_safe_verify_error(&error))?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&artifact_verify_json(&manifest)).unwrap_or_default()
        );
    } else {
        println!("ok=true");
        println!("format={}", manifest.format);
        println!("schemaVersion={}", manifest.schema_version);
        println!("artifactDigest={}", manifest.integrity.artifact);
        println!("worker={}", manifest.worker.name);
        println!("bundleDigest={}", manifest.bundle.digest);
        println!("modules={}", manifest.modules.len());
        match &manifest.assets {
            Some(assets) => {
                println!("assetManifest={}", assets.manifest.sha256);
                println!("assetObjects={}", assets.objects.len());
            }
            None => {
                println!("assetManifest=none");
                println!("assetObjects=0");
            }
        }
    }
    Ok(())
}

/// Deploy has one additional dimension over ordinary plane commands: the
/// credential itself may be overridden for this invocation through
/// `--token-file`. Read it here (never log it) and merge it with the
/// selected profile in the pure resolver.
fn selected_deploy_plane_profile(
    args: &[String],
) -> Result<(Option<String>, of_local::plane::PlaneProfile), String> {
    let cfg = load_plane_config()?;
    let token = match arg(args, "--token-file") {
        Some(path) => Some(read_plane_token_file(path)?),
        None => None,
    };
    let overrides = of_local::plane::PlaneDeployOverrides {
        site: arg(args, "--site").map(str::to_string),
        token,
        cell_id: arg(args, "--cell").map(str::to_string),
        team_id: arg(args, "--team").map(str::to_string),
    };
    of_local::plane::resolve_deploy_profile(&cfg, arg(args, "--profile"), &overrides)
}

fn present_flags(args: &[String], names: &[&'static str]) -> Vec<&'static str> {
    names
        .iter()
        .copied()
        .filter(|name| arg(args, name).is_some())
        .collect()
}

/// Mode selection is explicit and fail-closed. `--url` is kept as the
/// legacy standalone management endpoint for compatibility; it is never
/// reinterpreted as a control-plane URL just because a profile exists.
/// Plane-only target flags therefore cannot be combined with `--url` or
/// `--root` and then silently ignored.
fn check_deploy_target_flag_mix(args: &[String]) -> Result<(), String> {
    let plane_flags = present_flags(args, &["--profile", "--site", "--cell", "--team"]);
    let has_token_file = arg(args, "--token-file").is_some();
    if arg(args, "--root").is_some() {
        let mut bad = plane_flags.clone();
        if has_token_file {
            bad.push("--token-file");
        }
        if !bad.is_empty() {
            return Err(format!(
                "--root selects a standalone local deploy; control-plane target flag(s) {} do not apply",
                bad.join(", ")
            ));
        }
    }
    if arg(args, "--url").is_some() && !plane_flags.is_empty() {
        return Err(format!(
            "--url selects the standalone management endpoint; control-plane target flag(s) {} do not apply (use --site without --url for a plane target override)",
            plane_flags.join(", ")
        ));
    }
    Ok(())
}

fn plane_token_file_error(error: of_securefs::PrivateFileError) -> String {
    use of_securefs::PrivateFileError;
    match error {
        PrivateFileError::Open(e) => format!("open token file: {e}"),
        PrivateFileError::Stat(e) => format!("stat token file: {e}"),
        PrivateFileError::Read(e) => format!("read token file: {e}"),
        PrivateFileError::NotRegularFile => "token file must be a regular file".into(),
        PrivateFileError::BadMode(mode) => {
            format!("token file must be mode 0600 (got {mode:03o})")
        }
        PrivateFileError::BadOwner => "token file must be owned by the effective user".into(),
        PrivateFileError::TooLarge => "token file is too large".into(),
    }
}

fn read_plane_token_file(path: &str) -> Result<String, String> {
    const PLANE_TOKEN_FILE_MAX_BYTES: u64 = 4096;
    let raw = of_securefs::read_private_file_nofollow(
        std::path::Path::new(path),
        PLANE_TOKEN_FILE_MAX_BYTES,
    )
    .map_err(plane_token_file_error)?;
    let raw = String::from_utf8(raw).map_err(|e| format!("read token file: {e}"))?;
    let token = raw.trim().to_string();
    if token.is_empty() {
        return Err("token file is empty".into());
    }
    of_local::plane::validate_token(&token)?;
    Ok(token)
}

fn read_plane_token(args: &[String]) -> Result<String, String> {
    let raw = if let Some(path) = arg(args, "--token-file") {
        return read_plane_token_file(path);
    } else if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        prompt_hidden_line(
            "Paste a plane API key or admin token (input hidden; or use `of login --browser`): ",
        )?
    } else {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| format!("read token stdin: {e}"))?;
        s
    };
    let token = raw.trim().to_string();
    if token.is_empty() {
        return Err("no token given; paste one, pass --token-file, or use --browser".into());
    }
    of_local::plane::validate_token(&token)?;
    Ok(token)
}

fn json_ids(data: &serde_json::Value, list_key: &str, id_key: &str) -> Vec<String> {
    data.get(list_key)
        .and_then(|v| v.as_array())
        .map(|rows| {
            rows.iter()
                .filter_map(|row| row.get(id_key).and_then(|v| v.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// `of login` stores one plane credential profile. The token is verified
/// before it is written; cells are never created implicitly (they are
/// infrastructure), while a missing selected team is created explicitly so
/// a fresh local all-in-one has a usable account namespace.
/// Browser login: loopback listener + PKCE. The console shows an approval
/// page; on approval the browser is redirected to 127.0.0.1 with a one-time
/// code that only this process (holder of the PKCE verifier) can redeem.
async fn browser_login(args: &[String], plane_url: &str) -> Result<String, String> {
    browser_login_with_opener(args, plane_url, |auth_url| {
        let opener = if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        };
        let _ = std::process::Command::new(opener)
            .arg(auth_url.as_str())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    })
    .await
}

/// Which page the loopback listener shows the browser after the console
/// redirects back to `of login --browser`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallbackPage {
    /// The console approved; the CLI is redeeming the one-time code.
    Approved,
    /// The user pressed Deny in the console.
    Denied,
    /// The callback did not carry this login's state nonce.
    Mismatch,
}

fn html_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Self-contained page (inline CSS and SVG, no external assets) for the
/// browser-login callback. Colors, type and radii follow the console's
/// design tokens (`apps/console/app/assets/css/shell.css` in
/// openflare-control) so approval and callback read as one flow: dark by
/// default like the console, light under `prefers-color-scheme: light`.
fn callback_page_html(page: CallbackPage, console_host: &str, profile: &str) -> String {
    let host = html_escape(console_host);
    let profile = html_escape(profile);
    let (title, tone, icon, heading, detail) = match page {
        CallbackPage::Approved => (
            "Signed in",
            "ok",
            r#"<path d="M7 12.5l3.2 3.2L17 9" />"#,
            "You're signed in".to_string(),
            format!(
                "Approved <code>of</code> for <strong>{host}</strong> as profile \
                 <code>{profile}</code>. Your terminal is finishing up; \
                 you can close this tab."
            ),
        ),
        CallbackPage::Denied => (
            "Sign-in denied",
            "err",
            r#"<path d="M8.5 8.5l7 7M15.5 8.5l-7 7" />"#,
            "Sign-in denied".to_string(),
            format!(
                "No key was created for <strong>{host}</strong>. \
                 You can close this tab; run <code>of login --browser</code> again to retry."
            ),
        ),
        CallbackPage::Mismatch => (
            "Sign-in not completed",
            "err",
            r#"<path d="M12 7.5v5.5M12 16.5v.01" />"#,
            "Sign-in not completed".to_string(),
            "This approval does not match the <code>of login</code> waiting in your \
             terminal. Return to your terminal and run <code>of login --browser</code> again."
                .to_string(),
        ),
    };
    format!(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>{title} · OpenFlare</title>
<style>
:root {{
  --bg: #09090b; --s1: #111113; --b1: #232327; --t1: #fafafa; --t2: #c9c9cf;
  --t3: #8a8a93; --t4: #6b6b73; --ok: #3dd68c; --err: #ff5c57;
  --logo-ring: #fafaf8; --logo-flame: #ff7a45;
}}
@media (prefers-color-scheme: light) {{
  :root {{
    --bg: #fafaf8; --s1: #ffffff; --b1: #e3e3de; --t1: #0e0e10; --t2: #3a3a40;
    --t3: #66666e; --t4: #8a8a92; --ok: #138a50; --err: #d3302b;
    --logo-ring: #0e0e10; --logo-flame: #f6501e;
  }}
}}
* {{ box-sizing: border-box; }}
html, body {{ margin: 0; min-height: 100%; }}
body {{
  background: var(--bg); color: var(--t1);
  font: 14px/1.55 Geist, Inter, system-ui, -apple-system, "Segoe UI", sans-serif;
  display: flex; align-items: center; justify-content: center;
  min-height: 100vh; padding: 24px 16px;
  -webkit-font-smoothing: antialiased;
}}
main {{ width: 100%; max-width: 440px; display: flex; flex-direction: column; gap: 18px; }}
.brand {{ display: flex; align-items: center; gap: 10px; font-weight: 600; letter-spacing: -0.01em; }}
.gl {{
  font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 10.5px; letter-spacing: 0.06em; text-transform: uppercase; color: var(--t4);
}}
.card {{
  background: var(--s1); border: 1px solid var(--b1); border-radius: 12px;
  padding: 22px 22px 20px; display: flex; flex-direction: column; gap: 12px;
}}
.icon {{
  width: 36px; height: 36px; border-radius: 999px; display: grid; place-items: center;
  border: 1px solid currentColor;
}}
.icon svg {{ width: 20px; height: 20px; fill: none; stroke: currentColor; stroke-width: 2;
  stroke-linecap: round; stroke-linejoin: round; }}
.ok {{ color: var(--ok); }}
.err {{ color: var(--err); }}
h1 {{ margin: 0; font-size: 22px; font-weight: 600; letter-spacing: -0.03em; color: var(--t1); }}
p {{ margin: 0; color: var(--t2); overflow-wrap: anywhere; }}
strong {{ color: var(--t1); font-weight: 500; }}
code {{
  font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12.5px; color: var(--t1);
}}
.foot {{ font-size: 12.5px; color: var(--t3); }}
</style>
</head>
<body>
<main>
  <div class="brand">
    <svg width="26" height="26" viewBox="0 0 64 64" aria-hidden="true">
      <path d="M44.62 17.98A22 22 0 1 1 19.38 17.98" fill="none" style="stroke: var(--logo-ring)" stroke-width="7" stroke-linecap="round"/>
      <path d="M34 4C35.5 15 43 22 43 36A11 11 0 0 1 21 36C21 27.5 25.5 22 28 16C29 20.5 30.6 22.6 32 23.6C32.4 17 33 10.5 34 4Z" style="fill: var(--logo-flame)"/>
    </svg>
    <span>OpenFlare</span>
  </div>
  <section class="card" role="status">
    <div class="icon {tone}"><svg viewBox="0 0 24 24" aria-hidden="true">{icon}</svg></div>
    <div class="gl">CLI login</div>
    <h1>{heading}</h1>
    <p>{detail}</p>
  </section>
  <div class="foot">Return to your terminal to continue.</div>
</main>
</body>
</html>
"##
    )
}

fn new_pkce_verifier_challenge() -> Result<(String, String), String> {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let rand = ring::rand::SystemRandom::new();
    let mut raw = [0u8; 48];
    ring::rand::SecureRandom::fill(&rand, &mut raw).map_err(|_| "no randomness")?;
    let verifier = b64.encode(raw); // 64 chars, within PKCE 43..128
    let challenge = b64.encode(Sha256::digest(verifier.as_bytes()));
    Ok((verifier, challenge))
}

/// Answer the loopback client and close without a TCP reset: half-close the
/// write side, then briefly drain unread request bytes so the peer can read
/// the response before the socket is dropped.
async fn close_loopback_with_response(sock: &mut tokio::net::TcpStream, response: &[u8]) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let _ = sock.write_all(response).await;
    let _ = sock.shutdown().await;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(500);
    let mut discard = [0u8; 1024];
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, sock.read(&mut discard)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(_)) => continue,
        }
    }
}

/// Browser-login implementation with the opener seam separated so tests
/// can drive the loopback callback without starting a desktop browser.
async fn browser_login_with_opener<F>(
    args: &[String],
    plane_url: &str,
    open_auth_url: F,
) -> Result<String, String>
where
    F: FnOnce(&reqwest::Url),
{
    use base64::Engine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let console_raw = login_console_url(args)
        .ok_or("--browser needs --console-url <console origin> (or OF_CONSOLE_URL)")?;
    let console = of_local::plane::validate_plane_url(&console_raw)?;
    let console_host = reqwest::Url::parse(&console)
        .ok()
        .and_then(|u| {
            u.host_str()
                .map(|h| u.port().map_or(h.to_string(), |p| format!("{h}:{p}")))
        })
        .unwrap_or_else(|| console.clone());
    let profile_name = arg(args, "--profile").unwrap_or("default");
    let (mut verifier, mut challenge) = new_pkce_verifier_challenge()?;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let rand = ring::rand::SystemRandom::new();
    let mut st = [0u8; 24];
    ring::rand::SecureRandom::fill(&rand, &mut st).map_err(|_| "no randomness")?;
    let state = b64.encode(st);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind loopback listener: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("HOST"))
        .unwrap_or_else(|_| "this computer".into());
    let label: String = format!("of on {host}").chars().take(80).collect();
    let mut duplicate_retries = 0u8;
    let mut rate_limit_retries = 0u8;
    let registration = loop {
        match cli_auth_register(plane_url, &challenge, port, &label).await {
            Ok(registration) => break registration,
            Err(CliAuthRegisterError::Duplicate) => {
                if duplicate_retries >= CLI_AUTH_REGISTER_MAX_DUPLICATE_RETRIES {
                    return Err(
                        "plane repeatedly reported duplicate login registrations; run `of login` again"
                            .into(),
                    );
                }
                duplicate_retries += 1;
                (verifier, challenge) = new_pkce_verifier_challenge()?;
            }
            Err(CliAuthRegisterError::RateLimited { retry_after }) => {
                if retry_after > CLI_AUTH_REGISTER_MAX_RETRY_AFTER_SECONDS {
                    return Err(format!(
                        "plane rate limited login registration for {retry_after} seconds; run `of login` again later"
                    ));
                }
                if rate_limit_retries >= CLI_AUTH_REGISTER_MAX_RATE_LIMIT_RETRIES {
                    return Err(
                        "plane repeatedly rate limited login registration; run `of login` again later"
                            .into(),
                    );
                }
                rate_limit_retries += 1;
                if retry_after > 0 {
                    eprintln!(
                        "Plane rate limited login registration; retrying in {retry_after} seconds."
                    );
                    tokio::time::sleep(std::time::Duration::from_secs(retry_after)).await;
                }
            }
            Err(CliAuthRegisterError::Failure(err)) => return Err(err),
        }
    };
    let approval_wait_seconds = registration.expires_in_seconds;
    let mut auth_url =
        reqwest::Url::parse(&format!("{console}/cli-auth")).map_err(|e| e.to_string())?;
    auth_url
        .query_pairs_mut()
        .append_pair("id", &registration.id)
        .append_pair("state", &state);
    eprintln!(
        "Opening your browser to authorize the CLI.\nIf it does not open, visit:\n  {auth_url}\n"
    );
    open_auth_url(&auth_url);

    let code = tokio::time::timeout(std::time::Duration::from_secs(approval_wait_seconds), async {
        loop {
            let (mut sock, _) = listener.accept().await.map_err(|e| e.to_string())?;
            let bad_request = b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
            let head = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                let mut buf = vec![0u8; 8192];
                let mut filled = 0usize;
                loop {
                    if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
                        return Ok(Some(buf[..filled].to_vec()));
                    }
                    if filled == buf.len() {
                        return Ok(None);
                    }
                    match sock.read(&mut buf[filled..]).await {
                        Ok(0) => return Ok(None),
                        Ok(n) => filled += n,
                        Err(_) => return Err(()),
                    }
                }
            })
            .await;
            let head = match head {
                Ok(Ok(Some(head))) => head,
                Ok(Ok(None)) | Err(_) => {
                    close_loopback_with_response(&mut sock, bad_request).await;
                    continue;
                }
                Ok(Err(())) => continue,
            };
            let req = String::from_utf8_lossy(&head);
            let request_line = req.split("\r\n").next().unwrap_or("");
            let mut parts = request_line.split(' ');
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");
            let version = parts.next().unwrap_or("");
            if parts.next().is_some()
                || method.is_empty()
                || !target.starts_with('/')
                || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
            {
                close_loopback_with_response(&mut sock, bad_request).await;
                continue;
            }
            let Ok(u) = reqwest::Url::parse(&format!("http://127.0.0.1{target}")) else {
                close_loopback_with_response(&mut sock, bad_request).await;
                continue;
            };
            if u.path() != "/callback" {
                let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
                continue;
            }
            let q: std::collections::HashMap<_, _> = u.query_pairs().into_owned().collect();
            let respond = |page: CallbackPage| {
                let body = callback_page_html(page, &console_host, profile_name);
                format!("HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {}\r\ncache-control: no-store\r\nconnection: close\r\n\r\n{body}", body.len())
            };
            if q.get("state").map(String::as_str) != Some(state.as_str()) {
                let _ = sock.write_all(respond(CallbackPage::Mismatch).as_bytes()).await;
                continue; // wrong/forged state: keep waiting for the real callback
            }
            if let Some(err) = q.get("error") {
                let _ = sock.write_all(respond(CallbackPage::Denied).as_bytes()).await;
                return Err(format!(
                    "login denied in browser ({})",
                    sanitize_terminal_text(err)
                ));
            }
            if let Some(code) = q.get("code") {
                let _ = sock.write_all(respond(CallbackPage::Approved).as_bytes()).await;
                return Ok::<String, String>(code.clone());
            }
        }
    })
    .await
    .map_err(|_| {
        format!(
            "timed out waiting for browser approval; the login request expires after {approval_wait_seconds} seconds, so run `of login` again"
        )
    })??;

    let body = cli_auth_exchange(plane_url, &code, &verifier).await?;
    let token = body["data"]["token"]
        .as_str()
        .ok_or("exchange returned no token")?
        .to_string();
    of_local::plane::validate_token(&token)?;
    eprintln!(
        "Authorized. API key expires {}.",
        sanitize_terminal_text(body["data"]["expiresAt"].as_str().unwrap_or("?"))
    );
    Ok(token)
}

const CLI_AUTH_REGISTER_MAX_DUPLICATE_RETRIES: u8 = 3;
const CLI_AUTH_REGISTER_MAX_RATE_LIMIT_RETRIES: u8 = 3;
const CLI_AUTH_REGISTER_MAX_RETRY_AFTER_SECONDS: u64 = 60;
const CLI_AUTH_REGISTER_MAX_EXPIRY_SECONDS: u64 = 300;

#[derive(Debug)]
struct CliAuthRegistration {
    id: String,
    expires_in_seconds: u64,
}

#[derive(Debug)]
enum CliAuthRegisterError {
    Duplicate,
    RateLimited { retry_after: u64 },
    Failure(String),
}

fn valid_cli_auth_request_id(id: &str) -> bool {
    id.len() == 22
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Register the pending browser login with the plane. Registration is
/// unauthenticated: the approval page, not this request, is the privileged
/// step. Redirects are never followed, matching the exchange client below.
async fn cli_auth_register(
    plane_url: &str,
    challenge: &str,
    port: u16,
    label: &str,
) -> Result<CliAuthRegistration, CliAuthRegisterError> {
    let http = plane_one_off_client(plane_url, std::time::Duration::from_secs(30))
        .map_err(CliAuthRegisterError::Failure)?;
    let resp = http
        .post(format!("{plane_url}/api/v1/cli-auth/requests"))
        .json(&serde_json::json!({
            "challenge": challenge,
            "port": port,
            "label": label,
        }))
        .send()
        .await
        .map_err(|e| CliAuthRegisterError::Failure(format!("registration request: {e}")))?;
    let status = resp.status();
    if status.is_redirection() {
        return Err(CliAuthRegisterError::Failure(format!(
            "registration endpoint returned {status}; refusing to follow redirects"
        )));
    }
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok());
        return Err(match retry_after {
            Some(retry_after) => CliAuthRegisterError::RateLimited { retry_after },
            None => CliAuthRegisterError::Failure(
                "registration rate limited (429) without a valid Retry-After header".into(),
            ),
        });
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| CliAuthRegisterError::Failure(format!("registration response: {e}")))?;
    if status == reqwest::StatusCode::CONFLICT
        && body["error"]["code"].as_str() == Some("OF_CLI_AUTH_REQUEST_EXISTS")
    {
        return Err(CliAuthRegisterError::Duplicate);
    }
    if !status.is_success() {
        return Err(CliAuthRegisterError::Failure(format!(
            "registration failed ({status}): {}",
            body["error"]["message"].as_str().unwrap_or("unknown error")
        )));
    }
    let id = body["data"]["id"]
        .as_str()
        .ok_or_else(|| CliAuthRegisterError::Failure("registration returned no id".into()))?;
    if !valid_cli_auth_request_id(id) {
        return Err(CliAuthRegisterError::Failure(
            "registration returned a malformed id".into(),
        ));
    }
    let expires_in_seconds = body["data"]["expiresInSeconds"]
        .as_u64()
        .filter(|seconds| (1..=CLI_AUTH_REGISTER_MAX_EXPIRY_SECONDS).contains(seconds))
        .ok_or_else(|| {
            CliAuthRegisterError::Failure(
                "registration returned an invalid expiresInSeconds".into(),
            )
        })?;
    Ok(CliAuthRegistration {
        id: id.to_string(),
        expires_in_seconds,
    })
}

/// One-off client for a validated plane URL. Loopback targets bypass
/// system proxies, exactly as in `PlaneClient`: the login exchange
/// below posts a one-time code and PKCE verifier to this URL, and a
/// plaintext loopback profile routed through `HTTP_PROXY`/`ALL_PROXY`
/// would hand both to the proxy, where they can be redeemed for a
/// bearer token. Remote HTTPS targets keep the system proxy.
fn plane_one_off_client(
    plane_url: &str,
    timeout: std::time::Duration,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout);
    if of_local::plane::plane_url_is_loopback(plane_url) {
        builder = builder.no_proxy();
    }
    builder.build().map_err(|e| e.to_string())
}

/// Redeem the browser login's one-time code. Redirects are never
/// followed: a 307/308 would otherwise replay the code and PKCE
/// verifier to a different origin.
async fn cli_auth_exchange(
    plane_url: &str,
    code: &str,
    verifier: &str,
) -> Result<serde_json::Value, String> {
    let http = plane_one_off_client(plane_url, std::time::Duration::from_secs(30))?;
    let resp = http
        .post(format!("{plane_url}/api/v1/cli-auth/exchange"))
        .json(&serde_json::json!({"code": code, "verifier": verifier}))
        .send()
        .await
        .map_err(|e| format!("exchange request: {e}"))?;
    let status = resp.status();
    if status.is_redirection() {
        return Err(format!(
            "exchange endpoint returned {status}; refusing to follow redirects"
        ));
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("exchange response: {e}"))?;
    if !status.is_success() {
        return Err(format!(
            "exchange failed ({status}): {}",
            body["error"]["message"].as_str().unwrap_or("unknown error")
        ));
    }
    Ok(body)
}

/// Reachability probe for the plane before a browser login starts.
async fn plane_preflight(plane_url: &str) -> Result<(), String> {
    let http = plane_one_off_client(plane_url, std::time::Duration::from_secs(10))?;
    let resp = http
        .get(format!("{plane_url}/healthz"))
        .send()
        .await
        .map_err(|e| plane_unreachable_message(plane_url, e))?;
    if resp.status().is_redirection() {
        return Err(format!(
            "plane at {plane_url} returned {}; refusing to follow redirects (check --url)",
            resp.status()
        ));
    }
    resp.error_for_status()
        .map_err(|e| format!("plane at {plane_url} is not healthy: {e} (check --url)"))?;
    Ok(())
}

/// One honest sentence everywhere a credential fails verification: what
/// went wrong plus how an operator mints a replacement key.

/// GET one discovery collection during login. `Ok(None)` means the plane
/// authenticated the credential but refused the listing — a scoped API
/// key without the resource's read scope, or a member credential outside
/// its grants. The caller may still honor an explicit `--cell`/`--team`
/// then, but can neither verify nor enumerate anything.
async fn discovery_ids(
    client: &of_local::plane::PlaneClient,
    path: &str,
    list_key: &str,
    id_key: &str,
) -> Result<Option<Vec<String>>, String> {
    let (status, json, raw) = client.get_raw(path).await?;
    match status {
        200 => {
            let data = json.get("data").cloned().unwrap_or(json);
            Ok(Some(json_ids(&data, list_key, id_key)))
        }
        401 => Err(INVALID_CREDENTIAL_HINT.into()),
        403 => Ok(None),
        _ => Err(of_local::plane::plane_error_str(status, &json, &raw)),
    }
}

/// Console origin for `of login --browser`: `--console-url`, then
/// `OF_CONSOLE_URL`.
fn login_console_url(args: &[String]) -> Option<String> {
    arg(args, "--console-url")
        .map(str::to_string)
        .or_else(|| std::env::var("OF_CONSOLE_URL").ok())
}

/// Plane API target for `of login`: an explicit `--url`/`--site`, then
/// `OF_PLANE_URL`, then (browser login only) the console origin, then the
/// local all-in-one. Explicit targets always win so a console hosted apart
/// from its plane API still works.
fn resolve_login_plane_url(
    url_flag: Option<&str>,
    env_plane: Option<String>,
    browser_console: Option<&str>,
) -> String {
    url_flag
        .map(str::to_string)
        .or(env_plane)
        .or_else(|| browser_console.map(str::to_string))
        .unwrap_or_else(|| of_local::plane::LOCAL_ALL_IN_ONE_PLANE_URL.to_string())
}

async fn cmd_login(args: &[String]) -> Result<(), String> {
    if !positional(args).is_empty() {
        return Err("of login takes no positional arguments".into());
    }
    let profile_name = arg(args, "--profile").unwrap_or("default");
    of_local::plane::validate_profile_name(profile_name)?;
    // `--site` is the target-site alias for `--url`; both naming the same
    // target is fine, a disagreement is a hard error.
    let url_flag = match (arg(args, "--url"), arg(args, "--site")) {
        (Some(u), Some(s)) if u != s => {
            return Err("--url and --site disagree; pass one target".into());
        }
        (Some(u), _) => Some(u),
        (None, s) => s,
    };
    let browser = args.iter().any(|a| a == "--browser");
    // Browser login: the console and the plane API usually share one
    // origin, so a console URL with no explicit plane target means "sign
    // in to that site", not the local all-in-one.
    let console = if browser {
        login_console_url(args)
            .map(|raw| of_local::plane::validate_plane_url(&raw))
            .transpose()?
    } else {
        None
    };
    let url_source = if url_flag.is_some() {
        "--url"
    } else if std::env::var("OF_PLANE_URL").is_ok() {
        "OF_PLANE_URL"
    } else if console.is_some() {
        "console origin"
    } else {
        "default"
    };
    let raw_url = resolve_login_plane_url(
        url_flag,
        std::env::var("OF_PLANE_URL").ok(),
        console.as_deref(),
    );
    let url = of_local::plane::validate_plane_url(&raw_url)?;
    let token = if browser {
        eprintln!("Plane API: {url} (from {url_source})");
        // Fail fast on a wrong --url before the user approves anything;
        // approval mints a 90-day key that would otherwise be wasted.
        plane_preflight(&url).await?;
        browser_login(args, &url).await?
    } else {
        read_plane_token(args)?
    };
    let mut profile = of_local::plane::PlaneProfile {
        url,
        token,
        cell_id: None,
        team_id: None,
    };
    let client = of_local::plane::PlaneClient::new(&profile)?;
    // Verify before writing anything: a rejected credential must never
    // land in the config file. The identity probe is the one surface
    // every credential kind passes authentication on — scoped keys cannot
    // list cells, so discovery alone cannot tell a valid narrow key from
    // a garbage token. A 403 there still proves authentication; only the
    // 401 verdict and planes too old for introspection need discovery to
    // carry the proof.
    let probe = of_local::plane::probe_identity(&client)
        .await
        .map_err(|e| plane_unreachable_message(&profile.url, e))?;
    if probe == of_local::plane::IdentityOutcome::Invalid {
        return Err(INVALID_CREDENTIAL_HINT.into());
    }
    let cell_ids = discovery_ids(&client, "/api/v1/cells", "cells", "cellId").await?;
    let requested_cell = arg(args, "--cell");
    let cell = if let Some(cell) = requested_cell {
        match &cell_ids {
            Some(ids) if !ids.iter().any(|id| id == cell) => {
                return Err(format!("cell '{cell}' does not exist on the target plane"));
            }
            None => eprintln!(
                "of: warning: the credential may not list cells (missing scope 'cells:read'); trusting unverified --cell '{cell}'"
            ),
            _ => {}
        }
        cell.to_string()
    } else if cell_ids.as_ref().is_some_and(|ids| ids.len() == 1) {
        cell_ids.as_ref().unwrap()[0].clone()
    } else {
        let msg = match &cell_ids {
            Some(ids) => format!("target plane has {} cells; pass --cell <id>", ids.len()),
            None => "the credential may not list cells (missing scope 'cells:read'); \
                      pass --cell <id> explicitly or use a key with broader scope"
                .into(),
        };
        if browser {
            // The browser flow already minted a key. Keep it: save the
            // profile without a cell so the approval is not thrown away.
            let path = plane_config_path()?;
            let _lock = of_local::plane::lock_config(&path)?;
            let mut cfg = load_plane_config()?;
            of_local::plane::upsert_profile(&mut cfg, profile_name, profile.clone())?;
            cfg.current_profile = Some(profile_name.to_string());
            of_local::plane::save_config(&path, &cfg)?;
            return Err(format!(
                "{msg}. Signed in and saved profile '{profile_name}' without a cell; \
                 create a cell on the plane, then run `of login --browser --cell <id>` again"
            ));
        }
        return Err(msg);
    };
    profile.cell_id = Some(cell.clone());

    let team_ids = discovery_ids(&client, "/api/v1/teams", "teams", "teamId").await?;
    let requested_team = arg(args, "--team");
    let mut created_team = false;
    let team = if let Some(team) = requested_team {
        match &team_ids {
            Some(ids) if !ids.iter().any(|id| id == team) => {
                client
                    .post(
                        "/api/v1/teams",
                        serde_json::json!({"teamId": team, "name": team}),
                    )
                    .await
                    .map_err(|e| format!("create team '{team}': {e}"))?;
                created_team = true;
            }
            None => eprintln!(
                "of: warning: the credential may not list teams (missing scope 'teams:read'); trusting unverified --team '{team}'"
            ),
            _ => {}
        }
        team.to_string()
    } else if team_ids.as_ref().is_some_and(|ids| ids.len() == 1) {
        team_ids.as_ref().unwrap()[0].clone()
    } else if team_ids.as_ref().is_some_and(|ids| ids.is_empty()) {
        client
            .post(
                "/api/v1/teams",
                serde_json::json!({"teamId": "local", "name": "Local"}),
            )
            .await
            .map_err(|e| format!("create team 'local': {e}"))?;
        created_team = true;
        "local".to_string()
    } else if team_ids.is_none() {
        return Err(
            "the credential may not list teams (missing scope 'teams:read'); \
             pass --team <id> explicitly or use a key with broader scope"
                .into(),
        );
    } else {
        return Err(format!(
            "target plane has {} teams; pass --team <id>",
            team_ids.as_ref().map(Vec::len).unwrap_or(0)
        ));
    };
    profile.team_id = Some(team.clone());

    let path = plane_config_path()?;
    let _lock = of_local::plane::lock_config(&path)?;
    let mut cfg = load_plane_config()?;
    of_local::plane::upsert_profile(&mut cfg, profile_name, profile.clone())?;
    cfg.current_profile = Some(profile_name.to_string());
    of_local::plane::save_config(&path, &cfg)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "profile": profile_name,
            "url": profile.url,
            "cellId": cell,
            "teamId": team,
            "createdTeam": created_team,
            "identity": match &probe {
                of_local::plane::IdentityOutcome::Identity(report) => Some(report.login.clone()),
                _ => None,
            },
            "credentialShape": of_local::plane::credential_shape(&profile.token).as_str(),
            "config": path,
        }))
        .unwrap_or_default()
    );
    Ok(())
}

fn cmd_logout(args: &[String]) -> Result<(), String> {
    let cfg_path = plane_config_path()?;
    let _lock = of_local::plane::lock_config(&cfg_path)?;
    let mut cfg = load_plane_config()?;
    let (name, _) = of_local::plane::resolve_profile(&cfg, arg(args, "--profile"))?;
    if !of_local::plane::remove_profile(&mut cfg, &name)? {
        return Err(format!("profile '{name}' does not exist"));
    }
    of_local::plane::save_config(&cfg_path, &cfg)?;
    println!("logged out profile '{name}'");
    Ok(())
}

fn cmd_profiles(args: &[String]) -> Result<(), String> {
    if !positional(args).is_empty() {
        return Err("of profiles takes no positional arguments".into());
    }
    let cfg = load_plane_config()?;
    if json_mode(args) {
        let profiles: Vec<serde_json::Value> = cfg
            .profiles
            .iter()
            .map(|(name, profile)| {
                serde_json::json!({
                    "name": name,
                    "url": profile.url,
                    "cellId": profile.cell_id,
                    "teamId": profile.team_id,
                    "current": cfg.current_profile.as_deref() == Some(name),
                })
            })
            .collect();
        print_json(&serde_json::json!({
            "currentProfile": cfg.current_profile,
            "profiles": profiles,
        }));
        return Ok(());
    }
    if cfg.profiles.is_empty() {
        println!(
            "no profiles configured; {}",
            of_local::plane::sign_in_hint()
        );
        return Ok(());
    }
    for (name, profile) in &cfg.profiles {
        let cur = if cfg.current_profile.as_deref() == Some(name) {
            "*"
        } else {
            " "
        };
        println!(
            "{cur} {name}\t{}\tcell={}\tteam={}",
            profile.url,
            profile.cell_id.as_deref().unwrap_or("-"),
            profile.team_id.as_deref().unwrap_or("-")
        );
    }
    Ok(())
}

/// `of whoami` verifies the profile's credential against the plane and
/// reports what it can prove — never more. Planes with key introspection
/// answer scoped API keys with the key's own label, scopes and expiry;
/// older planes authenticate the key and then refuse introspection (403),
/// which still proves validity but renders no key metadata. Planes
/// without the endpoint fall back to the cells listing as the validity
/// witness. A rejected credential exits non-zero.
async fn cmd_whoami(args: &[String]) -> Result<(), String> {
    use of_local::plane::{probe_identity, IdentityOutcome};
    let (name, profile) = selected_plane_profile(args)?;
    let client = of_local::plane::PlaneClient::new(&profile)?;
    let probe = probe_identity(&client)
        .await
        .map_err(|e| plane_unreachable_message(&profile.url, e))?;
    // Best-effort context: scoped keys and member credentials are
    // authenticated long before authorization decides whether they may
    // enumerate infrastructure, so a refused listing is information,
    // not a failure.
    let (cells_status, cells_json, _) = client
        .get_raw("/api/v1/cells")
        .await
        .map_err(|e| plane_unreachable_message(&profile.url, e))?;
    let valid = match &probe {
        IdentityOutcome::Identity(_) | IdentityOutcome::ScopeDenied => Some(true),
        IdentityOutcome::Invalid => Some(false),
        IdentityOutcome::Unavailable => match cells_status {
            200 => Some(true),
            401 => Some(false),
            _ => None,
        },
    };
    let identity = match &probe {
        IdentityOutcome::Identity(report) => Some(report.login.clone()),
        _ => None,
    };
    // The plane's own credential-kind verdict wins when it is offered;
    // the login-based heuristic is the fallback for planes that predate
    // authType.
    let kind = of_local::plane::credential_kind(&probe, &profile.token);
    let introspection = match &probe {
        IdentityOutcome::Identity(_) => Some("full"),
        IdentityOutcome::ScopeDenied => Some("denied"),
        IdentityOutcome::Unavailable => Some("unavailable"),
        IdentityOutcome::Invalid => None,
    };
    // Key metadata is rendered exactly as the plane reported it; the only
    // derived field is the relative expiry rendering, computed — never
    // guessed — from the absolute timestamp the plane sent.
    let key = match &probe {
        IdentityOutcome::Identity(report) => report.key.as_ref().map(|k| {
            serde_json::json!({
                "id": k.id,
                "label": k.label,
                "scopes": k.scopes,
                "createdAt": k.created_at,
                "expiresAt": k.expires_at,
                "expiresIn": k
                    .expires_at
                    .as_deref()
                    .and_then(|e| of_local::plane::render_relative_expiry(e, chrono::Utc::now())),
                "lastUsedAt": k.last_used_at,
            })
        }),
        _ => None,
    };
    let cells = if cells_status == 200 {
        let data = cells_json.get("data").cloned().unwrap_or(cells_json);
        Some(json_ids(&data, "cells", "cellId"))
    } else {
        None
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "profile": name,
            "url": profile.url,
            "cellId": profile.cell_id,
            "teamId": profile.team_id,
            "credential": {
                "kind": kind,
                "valid": valid,
                "identity": identity,
                "introspection": introspection,
                "key": key,
            },
            "cells": cells,
        }))
        .unwrap_or_default()
    );
    match valid {
        Some(false) => Err(INVALID_CREDENTIAL_HINT.into()),
        None => Err(
            "could not verify the credential: the plane has no introspection endpoint \
             and the cells listing answered neither 200 nor 401"
                .into(),
        ),
        Some(true) => Ok(()),
    }
}

fn read_flagship_config_input(path: &str, app_id: &str) -> Result<serde_json::Value, String> {
    let raw = if path == "-" {
        let mut bytes = Vec::new();
        std::io::stdin()
            .read_to_end(&mut bytes)
            .map_err(|e| format!("read Flagship config from stdin: {e}"))?;
        bytes
    } else {
        std::fs::read(path).map_err(|e| format!("read Flagship config '{path}': {e}"))?
    };
    if raw.is_empty() || raw.len() > 1024 * 1024 {
        return Err("Flagship config input must be 1 byte to 1 MiB of JSON".into());
    }
    let value: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|e| format!("Flagship config is not valid JSON: {e}"))?;
    let object = value
        .as_object()
        .ok_or("Flagship config must be a JSON object")?;
    if let Some(existing) = object.get("appId") {
        if existing.as_str() != Some(app_id) {
            return Err("Flagship config appId does not match the command app id".into());
        }
    }
    let mut validation_object = object.clone();
    validation_object.insert("appId".into(), serde_json::Value::String(app_id.into()));
    let serialized = serde_json::to_string(&serde_json::Value::Object(validation_object))
        .map_err(|_| "Flagship config cannot be encoded as JSON".to_string())?;
    snapshot_protocol::compute_desired::validate_flagship_config(&serialized)
        .map_err(|e| format!("invalid Flagship config: {e}"))?;
    Ok(value)
}

async fn publish_flagship_change(
    client: &of_local::plane::PlaneClient,
    cell: &str,
) -> Result<serde_json::Value, String> {
    client
        .post(
            &format!("/api/v1/cells/{cell}/publish"),
            serde_json::json!({"cause": "FLAGSHIP"}),
        )
        .await
        .map_err(|e| {
            format!(
                "Flagship store changed, but publishing the cell failed: {e}; retry the command or run `of flagship publish` before relying on the change"
            )
        })
}

async fn cmd_flagship(args: &[String]) -> Result<(), String> {
    let pos = positional(args);
    let action = pos.first().map(String::as_str).unwrap_or("");
    let arity_ok = match action {
        "list" | "ls" | "publish" => pos.len() == 1,
        "get" | "delete" | "rm" => pos.len() == 2,
        "put" => pos.len() == 3,
        _ => false,
    };
    if !arity_ok {
        return Err("usage: of flagship list|get <app-id>|put <app-id> <config-file|->|delete <app-id>|publish [--profile <name>]".into());
    }
    let (client, cell, team) = plane_context(args).await?;
    let base = format!("/api/v1/cells/{cell}/teams/{team}/flagship/apps");
    match action {
        "list" | "ls" => print_json(&client.get(&base).await?),
        "publish" => {
            let published = client
                .post(
                    &format!("/api/v1/cells/{cell}/publish"),
                    serde_json::json!({"cause": "FLAGSHIP"}),
                )
                .await?;
            print_json(&serde_json::json!({
                "published": true,
                "revision": published.get("revision"),
            }));
        }
        "get" => {
            let app_id = pos.get(1).expect("arity checked");
            if !of_local::plane::valid_plane_flagship_app_id(app_id) {
                return Err("Flagship app id must match [A-Za-z0-9_.:-]{1,128}".into());
            }
            let list = client.get(&base).await?;
            let app = list
                .get("apps")
                .and_then(|v| v.as_array())
                .and_then(|apps| {
                    apps.iter()
                        .find(|app| app.get("appId").and_then(|v| v.as_str()) == Some(app_id))
                })
                .cloned()
                .ok_or_else(|| format!("Flagship app '{app_id}' not found"))?;
            print_json(&app);
        }
        "put" => {
            let app_id = pos.get(1).expect("arity checked");
            if !of_local::plane::valid_plane_flagship_app_id(app_id) {
                return Err("Flagship app id must match [A-Za-z0-9_.:-]{1,128}".into());
            }
            let config = read_flagship_config_input(pos.get(2).expect("arity checked"), app_id)?;
            let segment = of_local::plane::id_segment(app_id)?;
            client
                .put(
                    &format!("{base}/{segment}"),
                    serde_json::json!({"config": config}),
                )
                .await?;
            let published = publish_flagship_change(&client, &cell).await?;
            print_json(&serde_json::json!({
                "appId": app_id,
                "published": true,
                "revision": published.get("revision"),
            }));
        }
        "delete" | "rm" => {
            let app_id = pos.get(1).expect("arity checked");
            if !of_local::plane::valid_plane_flagship_app_id(app_id) {
                return Err("Flagship app id must match [A-Za-z0-9_.:-]{1,128}".into());
            }
            let segment = of_local::plane::id_segment(app_id)?;
            client.delete(&format!("{base}/{segment}")).await?;
            let published = publish_flagship_change(&client, &cell).await?;
            print_json(&serde_json::json!({
                "appId": app_id,
                "deleted": true,
                "published": true,
                "revision": published.get("revision"),
            }));
        }
        _ => unreachable!("flagship arity validation rejects unknown actions"),
    }
    Ok(())
}

const KV_VALUE_OPTIONS: &[&str] = &[
    "--profile",
    "--namespace-id",
    "--namespace",
    "--prefix",
    "--cursor",
    "--limit",
    "--wait-ms",
    "--path",
    "--expiration",
    "--expiration-ttl",
    "--ttl",
    "--metadata",
];
const KV_BARE_OPTIONS: &[&str] = &["--json", "--yes"];

fn split_resource_option(token: &str) -> (&str, bool) {
    match token.split_once('=') {
        Some((name, _)) => (name, true),
        None => (token, false),
    }
}

/// Options end at the first `--`; after it every token is positional, even
/// when it is spelled like an option. Resource lookup helpers receive this
/// slice so a key named `--namespace` or `--bucket` cannot be mistaken for a
/// selector.
fn resource_option_args(args: &[String]) -> &[String] {
    match args.iter().position(|a| a == "--") {
        Some(index) => &args[..index],
        None => args,
    }
}

/// Fail closed on misspelled, duplicated, valueless, or irrelevant resource
/// options. The legacy positional scanner intentionally knows nothing about
/// individual resource commands; without this boundary a misspelled option or
/// an ignored write option used to be silently swallowed.
fn validate_resource_option_syntax(
    args: &[String],
    value_options: &[&str],
    bare_options: &[&str],
    label: &str,
) -> Result<(), String> {
    validate_resource_option_syntax_repeatable(args, value_options, bare_options, label, &[])
}

/// Strict resource option syntax with a small explicit allowlist for flags
/// whose repetition is part of the command contract (D1's repeated
/// `--migration name=path`). Repetition is not a generic escape hatch: every
/// occurrence is still syntax-checked, and all other duplicates fail closed.
fn validate_resource_option_syntax_repeatable(
    args: &[String],
    value_options: &[&str],
    bare_options: &[&str],
    label: &str,
    repeatable: &[&str],
) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut end_of_options = false;
    for (index, token) in args.iter().enumerate() {
        if end_of_options {
            break;
        }
        if token == "--" {
            end_of_options = true;
            continue;
        }
        if !token.starts_with("--") {
            continue;
        }
        let (name, has_inline_value) = split_resource_option(token);
        // Destructive commands are confirmed once at dispatch; individual
        // resource parsers must not reject the confirmation flag.
        if name == "--yes" {
            continue;
        }
        if bare_options.contains(&name) {
            if has_inline_value {
                return Err(format!("{name} does not take a value"));
            }
        } else if value_options.contains(&name) {
            if !has_inline_value {
                match args.get(index + 1) {
                    None => return Err(format!("{name} requires a value")),
                    Some(next) if next == "--" || next.starts_with("--") => {
                        return Err(format!(
                            "{name} requires a value (use {name}=<value> for a value starting with '--')"
                        ));
                    }
                    _ => {}
                }
            }
        } else {
            return Err(format!("unknown {label} option '{name}'"));
        }
        if !repeatable.contains(&name) && !seen.insert(name.to_string()) {
            return Err(format!("duplicate {name}"));
        }
    }
    Ok(())
}

fn validate_resource_action_options(
    args: &[String],
    allowed: &[&str],
    usage: &str,
) -> Result<(), String> {
    let mut end_of_options = false;
    for token in args {
        if end_of_options {
            break;
        }
        if token == "--" {
            end_of_options = true;
            continue;
        }
        if !token.starts_with("--") {
            continue;
        }
        let (name, _) = split_resource_option(token);
        if matches!(name, "--profile" | "--json" | "--yes") || allowed.contains(&name) {
            continue;
        }
        return Err(format!("{name} is not valid for {usage}"));
    }
    Ok(())
}

fn kv_option_args(args: &[String]) -> &[String] {
    resource_option_args(args)
}

fn validate_kv_option_syntax(args: &[String]) -> Result<(), String> {
    validate_resource_option_syntax(args, KV_VALUE_OPTIONS, KV_BARE_OPTIONS, "kv")
}

fn validate_kv_action_options(
    args: &[String],
    allowed: &[&str],
    usage: &str,
) -> Result<(), String> {
    validate_resource_action_options(args, allowed, usage)
}

fn validate_kv_namespace_title(title: &str) -> Result<(), String> {
    // The plane uses JavaScript/zod string length semantics: UTF-16 code
    // units, not UTF-8 bytes. Keep the client-side rejection exactly aligned
    // for non-ASCII titles instead of being accidentally stricter.
    let units = title.encode_utf16().count();
    if title.is_empty() || units > 63 {
        return Err("kv namespace title must be 1-63 characters".into());
    }
    Ok(())
}

fn validate_kv_namespace_id(id: &str) -> Result<(), String> {
    // OpenFlare resource ids match the plane's 26 lowercase alphanumeric
    // `resourceId` schema. Reject impossible ids before a network
    // round trip; titles belong in --namespace, never in --namespace-id.
    if id.len() == 26
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        Ok(())
    } else {
        Err("kv namespace id must be the server-minted 26-character lowercase id".into())
    }
}

async fn cmd_kv(args: &[String]) -> Result<(), String> {
    validate_kv_option_syntax(args)?;
    let pos = positional(args);
    if pos.first().is_some_and(|v| v == "key") {
        return cmd_kv_key(args, &pos).await;
    }
    if pos.first().is_some_and(|v| v == "bulk") {
        return cmd_kv_bulk(args, &pos).await;
    }
    if pos
        .first()
        .is_some_and(|v| v != "namespace" && v != "namespaces")
    {
        return Err("usage: of kv namespace list|create|delete [args] | of kv key list|get|put|delete [args] | of kv bulk put|delete [args]".into());
    }
    let action = pos.get(1).map(String::as_str).unwrap_or("");
    let arity_ok = match action {
        "list" | "ls" => pos.len() == 2,
        "create" | "delete" | "rm" => pos.len() == 3,
        _ => false,
    };
    if !arity_ok {
        return Err("usage: of kv namespace list|create <title>|delete <title|namespace-id> [--profile <name>] [--json]".into());
    }
    validate_kv_action_options(args, &[], "of kv namespace")?;
    let options = kv_option_args(args);
    let (client, cell, team) = plane_context(options).await?;
    let base = format!("/api/v1/cells/{cell}/kv/namespaces");
    match action {
        "list" | "ls" => print_json(&resource_list(&client, &format!("{base}?teamId={team}")).await?),
        "create" => {
            let title = pos.get(2).expect("arity checked");
            validate_kv_namespace_title(title)?;
            print_json(
                &client
                    .post(&base, serde_json::json!({"teamId": team, "title": title}))
                    .await?,
            );
        }
        "delete" | "rm" => {
            let wanted = pos.get(2).expect("arity checked");
            let list = resource_list(&client, &format!("{base}?teamId={team}")).await?;
            let id = of_local::plane::resolve_named_resource(&list, "namespaces", "namespace_id", "title", wanted)?;
            print_json(&client.delete(&format!("{base}/{id}")).await?);
        }
        _ => return Err("usage: of kv namespace list|create|delete [args] | of kv key list|get|put|delete [args] | of kv bulk put|delete [args]".into()),
    }
    Ok(())
}

fn validate_kv_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key == "." || key == ".." {
        return Err("kv key must be non-empty and not '.' or '..'".into());
    }
    if key.len() > 512 {
        return Err("kv key must be at most 512 bytes".into());
    }
    Ok(())
}

async fn kv_namespace_id(
    args: &[String],
    client: &of_local::plane::PlaneClient,
    base: &str,
    team: &str,
) -> Result<String, String> {
    let by_id = arg(args, "--namespace-id");
    let by_name = arg(args, "--namespace");
    match (by_id, by_name) {
        (Some(_), Some(_)) => Err("use exactly one of --namespace-id or --namespace".into()),
        (None, None) => {
            Err("kv key commands require --namespace-id <id> or --namespace <title|id>".into())
        }
        (Some(id), None) => {
            validate_kv_namespace_id(id)?;
            Ok(id.to_string())
        }
        (None, Some(wanted)) => {
            if wanted.is_empty() {
                return Err("--namespace must be a non-empty title or id".into());
            }
            let list = resource_list(client, &format!("{base}?teamId={team}")).await?;
            of_local::plane::resolve_named_resource(
                &list,
                "namespaces",
                "namespace_id",
                "title",
                wanted,
            )
        }
    }
}

/// Current default plane admin API JSON request cap (`MAX_JSON` in the
/// plane). Some cell-side budgets are intentionally larger, but requests
/// above this serialized size cannot cross the default ingress boundary.
const PLANE_JSON_BODY_MAX_BYTES: usize = 1024 * 1024;
/// The R2 object-op route deliberately reads up to 6 MiB because a 4 MiB
/// object inflates to about 5.6 MiB of base64 inside the op envelope.
const PLANE_R2_OP_JSON_BODY_MAX_BYTES: usize = 6 * 1024 * 1024;

fn scoped_cell_op_body(
    kind: &str,
    payload: serde_json::Value,
    max_bytes: usize,
    label: &str,
) -> Result<serde_json::Value, String> {
    let body = serde_json::json!({"kind": kind, "payload": payload});
    let body_len = serde_json::to_vec(&body)
        .map_err(|e| format!("serialize {label} {kind} op request: {e}"))?
        .len();
    if body_len > max_bytes {
        return Err(format!(
            "{label} {kind} op request is {body_len} bytes; plane JSON body limit is {max_bytes} bytes"
        ));
    }
    Ok(body)
}

/// Submit one resource-scoped op and use the plane's bounded unified op
/// lookup to wait for a terminal cell result. The op is asynchronous: a
/// timeout means the outcome is unknown, not that a write was rolled back,
/// so the error deliberately includes the op id and status.
async fn scoped_cell_op_with_options(
    client: &of_local::plane::PlaneClient,
    cell: &str,
    scope_path: &str,
    kind: &str,
    payload: serde_json::Value,
    wait_ms: u64,
    label: &str,
    max_bytes: usize,
    idempotent_submit: bool,
) -> Result<serde_json::Value, String> {
    let body = scoped_cell_op_body(kind, payload, max_bytes, label)?;
    let path = format!("/api/v1/cells/{cell}/{scope_path}/ops");
    let submitted = if idempotent_submit {
        client.post_idempotent(&path, body).await?
    } else {
        client.post(&path, body).await?
    };
    let op_id = submitted
        .get("opId")
        .or_else(|| submitted.get("id"))
        .and_then(|v| v.as_str())
        .ok_or("plane response has no op id")?;
    wait_plane_op(client, cell, op_id, wait_ms, label, kind).await
}

async fn scoped_cell_op(
    client: &of_local::plane::PlaneClient,
    cell: &str,
    scope_path: &str,
    kind: &str,
    payload: serde_json::Value,
    wait_ms: u64,
    label: &str,
) -> Result<serde_json::Value, String> {
    scoped_cell_op_with_options(
        client,
        cell,
        scope_path,
        kind,
        payload,
        wait_ms,
        label,
        PLANE_JSON_BODY_MAX_BYTES,
        false,
    )
    .await
}

async fn cmd_analytics(args: &[String]) -> Result<(), String> {
    let pos = positional(args);
    if pos.len() != 2 || pos[0] != "query" {
        return Err(
            "usage: of analytics query <dataset> --sql <text> | --file <path|-> [--wait-ms <n>]"
                .into(),
        );
    }
    let dataset = &pos[1];
    if dataset.is_empty()
        || dataset.len() > 256
        || !dataset
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err("dataset must match [A-Za-z0-9_]{1,256}".into());
    }
    let sql = analytics_sql_input(args)?;
    let wait_ms = cell_op_wait_ms(args)?;
    let (client, cell, team) = plane_context(args).await?;
    let submitted = client
        .post(
            &format!("/api/v1/cells/{cell}/analytics/query"),
            serde_json::json!({"teamId": team, "dataset": dataset, "sql": sql}),
        )
        .await?;
    let op_id = submitted
        .get("opId")
        .and_then(|v| v.as_str())
        .ok_or("plane response has no op id")?;
    let out = wait_plane_op(&client, &cell, op_id, wait_ms, "analytics", "AE_QUERY").await?;
    // The op result carries rows as a JSON string (`rows_json`) because the
    // cell→plane channel is shape-agnostic; users get the decoded form.
    match out
        .get("rows_json")
        .and_then(|v| v.as_str())
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
    {
        Some(rows) => print_json(&serde_json::json!({
            "rows": rows,
            "truncated": out.get("truncated").cloned().unwrap_or(serde_json::Value::Bool(false)),
        })),
        None => print_json(&out),
    }
    Ok(())
}

async fn kv_cell_op(
    client: &of_local::plane::PlaneClient,
    cell: &str,
    namespace_id: &str,
    kind: &str,
    payload: serde_json::Value,
    wait_ms: u64,
) -> Result<serde_json::Value, String> {
    let ns = of_local::plane::id_segment(namespace_id)?;
    scoped_cell_op(
        client,
        cell,
        &format!("kv/namespaces/{ns}"),
        kind,
        payload,
        wait_ms,
        "kv",
    )
    .await
}

async fn r2_cell_op(
    client: &of_local::plane::PlaneClient,
    cell: &str,
    bucket: &str,
    kind: &str,
    payload: serde_json::Value,
    wait_ms: u64,
) -> Result<serde_json::Value, String> {
    let bucket = of_local::plane::id_segment(bucket)?;
    scoped_cell_op_with_options(
        client,
        cell,
        &format!("r2/buckets/{bucket}"),
        kind,
        payload,
        wait_ms,
        "r2",
        PLANE_R2_OP_JSON_BODY_MAX_BYTES,
        kind == "R2_PUT",
    )
    .await
}

fn kv_put_value(args: &[String], pos: &[String]) -> Result<String, String> {
    let inline = pos.get(3);
    let path = arg(args, "--path");
    let value = match (inline, path) {
        (Some(_), Some(_)) => return Err("use either an inline value or --path, not both".into()),
        (Some(value), None) => value.clone(),
        (None, Some("-")) | (None, None) => {
            let mut value = String::new();
            std::io::stdin()
                .read_to_string(&mut value)
                .map_err(|e| format!("read kv value from stdin: {e}"))?;
            value
        }
        (None, Some(path)) => std::fs::read_to_string(path)
            .map_err(|e| format!("read kv value file '{path}': {e}"))?,
    };
    if value.len() > 1024 * 1024 {
        return Err("kv value must be at most 1 MiB for control-plane ops".into());
    }
    Ok(value)
}

fn kv_put_payload(args: &[String], key: &str, value: String) -> Result<serde_json::Value, String> {
    validate_kv_key(key)?;
    let expiration = num_flag::<u64>(args, "--expiration")?;
    let expiration_ttl_long = num_flag::<u64>(args, "--expiration-ttl")?;
    let expiration_ttl_wrangler = num_flag::<u64>(args, "--ttl")?;
    if expiration_ttl_long.is_some() && expiration_ttl_wrangler.is_some() {
        return Err("use only one of --expiration-ttl or --ttl".into());
    }
    let expiration_ttl = expiration_ttl_long.or(expiration_ttl_wrangler);
    if expiration.is_some() && expiration_ttl.is_some() {
        return Err("use either --expiration or --expiration-ttl/--ttl, not both".into());
    }
    if let Some(ttl) = expiration_ttl {
        if ttl < 60 {
            return Err("--expiration-ttl must be at least 60 seconds".into());
        }
    }
    if let Some(at) = expiration {
        let minimum = chrono::Utc::now().timestamp().max(0) as u64 + 60;
        if at < minimum {
            return Err("--expiration must be at least 60 seconds in the future".into());
        }
    }
    let mut payload = serde_json::json!({"key": key, "value": value});
    if let Some(at) = expiration {
        payload["expiration"] = serde_json::json!(at);
    }
    if let Some(ttl) = expiration_ttl {
        payload["expirationTtl"] = serde_json::json!(ttl);
    }
    if let Some(raw) = arg(args, "--metadata") {
        let metadata: serde_json::Value = serde_json::from_str(raw)
            .map_err(|e| format!("--metadata must be a JSON object: {e}"))?;
        if !metadata.is_object() {
            return Err("--metadata must be a JSON object".into());
        }
        if serde_json::to_vec(&metadata)
            .map_err(|e| e.to_string())?
            .len()
            > 1024
        {
            return Err("--metadata must be at most 1024 bytes when serialized".into());
        }
        payload["metadata"] = metadata;
    }
    Ok(payload)
}

fn validate_kv_key_arity(action: &str, len: usize) -> Result<(), String> {
    let ok = match action {
        "get" | "delete" | "rm" => len == 3,
        "put" => (3..=4).contains(&len),
        "list" | "ls" => len == 2,
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err("usage: of kv key list|get|put|delete [args]".into())
    }
}

fn kv_bulk_input(pos: &[String]) -> Result<String, String> {
    if !(2..=3).contains(&pos.len()) {
        return Err("usage: of kv bulk put|delete [json-file|-] [namespace args]".into());
    }
    let raw = match pos.get(2).map(String::as_str) {
        None | Some("-") => {
            let mut raw = String::new();
            std::io::stdin()
                .read_to_string(&mut raw)
                .map_err(|e| format!("read kv bulk JSON from stdin: {e}"))?;
            raw
        }
        Some(path) => std::fs::read_to_string(path)
            .map_err(|e| format!("read kv bulk JSON file '{path}': {e}"))?,
    };
    if raw.is_empty() {
        return Err("kv bulk input must be a non-empty JSON array".into());
    }
    Ok(raw)
}

fn kv_bulk_json_array(raw: &str, action: &str) -> Result<Vec<serde_json::Value>, String> {
    let parsed: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| format!("kv bulk {action} input must be a JSON array: {e}"))?;
    let values = parsed
        .as_array()
        .ok_or_else(|| format!("kv bulk {action} input must be a JSON array"))?
        .clone();
    if values.is_empty() || values.len() > 1000 {
        return Err(format!("kv bulk {action} accepts 1-1000 entries"));
    }
    Ok(values)
}

fn validate_kv_entry_options(
    entry: &serde_json::Map<String, serde_json::Value>,
    index: usize,
) -> Result<(), String> {
    let expiration = entry.get("expiration");
    let ttl = entry.get("expirationTtl");
    if expiration.is_some() && ttl.is_some() {
        return Err(format!(
            "entries[{index}] uses both expiration and expirationTtl"
        ));
    }
    if let Some(v) = expiration {
        let at = v
            .as_u64()
            .ok_or_else(|| format!("entries[{index}].expiration must be an integer"))?;
        if at > 9_007_199_254_740_991 {
            return Err(format!(
                "entries[{index}].expiration must be a JSON safe integer"
            ));
        }
        let minimum = chrono::Utc::now().timestamp().max(0) as u64 + 60;
        if at < minimum {
            return Err(format!(
                "entries[{index}].expiration must be at least 60 seconds in the future"
            ));
        }
    }
    if let Some(v) = ttl {
        let ttl = v
            .as_u64()
            .ok_or_else(|| format!("entries[{index}].expirationTtl must be an integer"))?;
        if ttl > 9_007_199_254_740_991 {
            return Err(format!(
                "entries[{index}].expirationTtl must be a JSON safe integer"
            ));
        }
        if ttl < 60 {
            return Err(format!(
                "entries[{index}].expirationTtl must be at least 60 seconds"
            ));
        }
    }
    if let Some(metadata) = entry.get("metadata") {
        if !metadata.is_object() {
            return Err(format!("entries[{index}].metadata must be a JSON object"));
        }
        if serde_json::to_vec(metadata)
            .map_err(|e| e.to_string())?
            .len()
            > 1024
        {
            return Err(format!(
                "entries[{index}].metadata must be at most 1024 bytes"
            ));
        }
    }
    Ok(())
}

fn normalize_kv_bulk_put_entry(
    object: &serde_json::Map<String, serde_json::Value>,
    index: usize,
) -> Result<serde_json::Map<String, serde_json::Value>, String> {
    for key in object.keys() {
        if !matches!(
            key.as_str(),
            "key"
                | "value"
                | "expiration"
                | "expirationTtl"
                | "expiration_ttl"
                | "metadata"
                | "base64"
        ) {
            return Err(format!("entries[{index}] has unknown field '{key}'"));
        }
    }
    let mut normalized = object.clone();
    match normalized.remove("base64") {
        None => {}
        Some(serde_json::Value::Bool(false)) => {}
        Some(serde_json::Value::Bool(true)) => {
            return Err(format!(
                "entries[{index}].base64 is not supported: control-plane KV ops accept UTF-8 text values"
            ));
        }
        Some(_) => return Err(format!("entries[{index}].base64 must be a boolean")),
    }
    let snake_ttl = normalized.remove("expiration_ttl");
    if snake_ttl.is_some() && normalized.contains_key("expirationTtl") {
        return Err(format!(
            "entries[{index}] uses both expiration_ttl and expirationTtl"
        ));
    }
    if let Some(ttl) = snake_ttl {
        normalized.insert("expirationTtl".into(), ttl);
    }
    validate_kv_entry_options(&normalized, index)?;
    Ok(normalized)
}

fn kv_bulk_put_payload(raw: &str) -> Result<serde_json::Value, String> {
    let values = kv_bulk_json_array(raw, "put")?;
    let mut entries = Vec::with_capacity(values.len());
    let mut seen = std::collections::BTreeSet::new();
    let mut total = 0usize;
    for (index, value) in values.into_iter().enumerate() {
        let object = value
            .as_object()
            .ok_or_else(|| format!("entries[{index}] must be an object"))?;
        let normalized = normalize_kv_bulk_put_entry(object, index)?;
        let key = normalized
            .get("key")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("entries[{index}].key must be a string"))?;
        validate_kv_key(key).map_err(|e| format!("entries[{index}]: {e}"))?;
        if !seen.insert(key.to_string()) {
            return Err(format!("duplicate kv bulk key '{key}'"));
        }
        let value = normalized
            .get("value")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("entries[{index}].value must be a string"))?;
        if value.len() > 1024 * 1024 {
            return Err(format!("entries[{index}].value must be at most 1 MiB"));
        }
        total += value.len();
        if total > 8 * 1024 * 1024 {
            return Err("kv bulk put aggregate values must be at most 8 MiB".into());
        }
        entries.push(serde_json::Value::Object(normalized));
    }
    Ok(serde_json::json!({"entries": entries}))
}

fn kv_bulk_delete_payload(raw: &str) -> Result<serde_json::Value, String> {
    let values = kv_bulk_json_array(raw, "delete")?;
    let mut keys = Vec::with_capacity(values.len());
    let mut seen = std::collections::BTreeSet::new();
    for (index, value) in values.into_iter().enumerate() {
        let key = if let Some(key) = value.as_str() {
            key
        } else if let Some(object) = value.as_object() {
            if object.len() != 1 || (object.contains_key("key") == object.contains_key("name")) {
                return Err(format!(
                    "entries[{index}] object may only contain key or name"
                ));
            }
            object
                .get("key")
                .or_else(|| object.get("name"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("entries[{index}].key must be a string"))?
        } else {
            return Err(format!(
                "entries[{index}] must be a key string or object with key or name"
            ));
        };
        validate_kv_key(key).map_err(|e| format!("entries[{index}]: {e}"))?;
        if !seen.insert(key.to_string()) {
            return Err(format!("duplicate kv bulk key '{key}'"));
        }
        keys.push(serde_json::json!(key));
    }
    Ok(serde_json::json!({"keys": keys}))
}

async fn cmd_kv_bulk(args: &[String], pos: &[String]) -> Result<(), String> {
    let action = pos.get(1).map(String::as_str).unwrap_or("");
    if !matches!(action, "put" | "delete" | "rm") {
        return Err("usage: of kv bulk put|delete [json-file|-] [namespace args]".into());
    }
    validate_kv_action_options(
        args,
        &["--namespace-id", "--namespace", "--wait-ms"],
        "of kv bulk",
    )?;
    let raw = kv_bulk_input(pos)?;
    let payload = if action == "put" {
        kv_bulk_put_payload(&raw)?
    } else {
        kv_bulk_delete_payload(&raw)?
    };
    let options = kv_option_args(args);
    let (client, cell, team) = plane_context(options).await?;
    let base = format!("/api/v1/cells/{cell}/kv/namespaces");
    let namespace_id = kv_namespace_id(options, &client, &base, &team).await?;
    let wait_ms = cell_op_wait_ms(options)?;
    let kind = if action == "put" {
        "KV_BULK_PUT"
    } else {
        "KV_BULK_DELETE"
    };
    print_json(&kv_cell_op(&client, &cell, &namespace_id, kind, payload, wait_ms).await?);
    Ok(())
}

async fn cmd_kv_key(args: &[String], pos: &[String]) -> Result<(), String> {
    let action = pos.get(1).map(String::as_str).unwrap_or("");
    validate_kv_key_arity(action, pos.len())?;
    let allowed: &[&str] = match action {
        "list" | "ls" => &[
            "--namespace-id",
            "--namespace",
            "--prefix",
            "--cursor",
            "--limit",
            "--wait-ms",
        ],
        "get" | "delete" | "rm" => &["--namespace-id", "--namespace", "--wait-ms"],
        "put" => &[
            "--namespace-id",
            "--namespace",
            "--path",
            "--expiration",
            "--expiration-ttl",
            "--ttl",
            "--metadata",
            "--wait-ms",
        ],
        _ => return Err("usage: of kv key list|get|put|delete [args]".into()),
    };
    validate_kv_action_options(args, allowed, "of kv key")?;
    let options = kv_option_args(args);
    let (client, cell, team) = plane_context(options).await?;
    let base = format!("/api/v1/cells/{cell}/kv/namespaces");
    let namespace_id = kv_namespace_id(options, &client, &base, &team).await?;
    let wait_ms = cell_op_wait_ms(options)?;
    match action {
        "get" => {
            let key = pos.get(2).expect("len checked");
            validate_kv_key(key)?;
            print_json(
                &kv_cell_op(
                    &client,
                    &cell,
                    &namespace_id,
                    "KV_GET",
                    serde_json::json!({"key": key}),
                    wait_ms,
                )
                .await?,
            );
        }
        "put" => {
            let key = pos.get(2).expect("len checked");
            let value = kv_put_value(options, pos)?;
            let payload = kv_put_payload(options, key, value)?;
            print_json(
                &kv_cell_op(&client, &cell, &namespace_id, "KV_PUT", payload, wait_ms).await?,
            );
        }
        "delete" | "rm" => {
            let key = pos.get(2).expect("len checked");
            validate_kv_key(key)?;
            print_json(
                &kv_cell_op(
                    &client,
                    &cell,
                    &namespace_id,
                    "KV_DELETE",
                    serde_json::json!({"key": key}),
                    wait_ms,
                )
                .await?,
            );
        }
        "list" | "ls" => {
            let mut payload = serde_json::json!({});
            if let Some(prefix) = arg(options, "--prefix") {
                if prefix.len() > 512 {
                    return Err("--prefix must be at most 512 bytes".into());
                }
                payload["prefix"] = serde_json::json!(prefix);
            }
            if let Some(cursor) = arg(options, "--cursor") {
                if cursor.len() > 512 {
                    return Err("--cursor must be at most 512 bytes".into());
                }
                payload["cursor"] = serde_json::json!(cursor);
            }
            if let Some(limit) = num_flag::<u16>(options, "--limit")? {
                if limit == 0 || limit > 1000 {
                    return Err("--limit must be 1-1000".into());
                }
                payload["limit"] = serde_json::json!(limit);
            }
            print_json(
                &kv_cell_op(&client, &cell, &namespace_id, "KV_LIST", payload, wait_ms).await?,
            );
        }
        _ => return Err("usage: of kv key list|get|put|delete [args]".into()),
    }
    Ok(())
}

const R2_VALUE_OPTIONS: &[&str] = &[
    "--profile",
    "--bucket",
    "--prefix",
    "--cursor",
    "--limit",
    "--delimiter",
    "--output",
    "--file",
    "--content-type",
    "--metadata",
    "--wait-ms",
];
const R2_BARE_OPTIONS: &[&str] = &["--json", "--yes", "--pipe"];

fn r2_option_args(args: &[String]) -> &[String] {
    resource_option_args(args)
}

fn validate_r2_option_syntax(args: &[String]) -> Result<(), String> {
    validate_resource_option_syntax(args, R2_VALUE_OPTIONS, R2_BARE_OPTIONS, "r2")
}

fn valid_r2_bucket_name(value: &str) -> Result<(), String> {
    of_local::plane::valid_plane_id("r2 bucket name", value)?;
    if value.len() < 3 {
        return Err("r2 bucket name must be at least 3 characters".into());
    }
    Ok(())
}

async fn cmd_r2(args: &[String]) -> Result<(), String> {
    validate_r2_option_syntax(args)?;
    let pos = positional(args);
    if pos.first().is_some_and(|v| v == "object") {
        return cmd_r2_object(args, &pos).await;
    }
    if pos.first().is_some_and(|v| v != "bucket" && v != "buckets") {
        return Err("usage: of r2 bucket list|create|delete [args] | of r2 object list|head|get|put|delete [args]".into());
    }
    let action = pos.get(1).map(String::as_str).unwrap_or("");
    let arity_ok = match action {
        "list" | "ls" => pos.len() == 2,
        "create" | "delete" | "rm" => pos.len() == 3,
        _ => false,
    };
    if !arity_ok {
        return Err(
            "usage: of r2 bucket list|create <name>|delete <name> [--profile <name>] [--json]"
                .into(),
        );
    }
    let allowed: &[&str] = if matches!(action, "delete" | "rm") {
        &["--wait-ms"]
    } else {
        &[]
    };
    validate_resource_action_options(args, allowed, "of r2 bucket")?;
    let options = r2_option_args(args);
    let (client, cell, team) = plane_context(options).await?;
    let base = format!("/api/v1/cells/{cell}/r2/buckets");
    match action {
        "list" | "ls" => {
            print_json(&resource_list(&client, &format!("{base}?teamId={team}")).await?)
        }
        "create" => {
            let name = pos.get(2).expect("arity checked");
            valid_r2_bucket_name(name)?;
            print_json(
                &client
                    .post(
                        &base,
                        serde_json::json!({"teamId": team, "bucketName": name}),
                    )
                    .await?,
            );
        }
        "delete" | "rm" => {
            let name = pos.get(2).expect("arity checked");
            valid_r2_bucket_name(name)?;
            let segment = of_local::plane::id_segment(name)?;
            let submitted = client.delete(&format!("{base}/{segment}")).await?;
            if let Some(op_id) = submitted.get("opId").and_then(|v| v.as_str()) {
                // Proxy-backed buckets detach asynchronously. The catalog row
                // disappears only after the cell reports that no multipart
                // upload is still using the remote mapping, so wait and print
                // the terminal result instead of implying synchronous deletion.
                let wait_ms = cell_op_wait_ms(options)?;
                print_json(
                    &wait_plane_op(&client, &cell, op_id, wait_ms, "r2", "R2_PROXY_DETACH").await?,
                );
            } else {
                print_json(&submitted);
            }
        }
        _ => unreachable!("r2 bucket arity validation rejects unknown actions"),
    }
    Ok(())
}

fn validate_r2_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("r2 object key must be non-empty and contain no control bytes".into());
    }
    if key.len() > 1024 {
        return Err("r2 object key must be at most 1024 bytes".into());
    }
    if key
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err("r2 object key must not contain '.' or '..' path segments".into());
    }
    Ok(())
}

fn validate_r2_object_arity(action: &str, len: usize) -> Result<(), String> {
    let ok = match action {
        "list" | "ls" => len == 2,
        "head" | "get" => len == 3,
        "put" => (3..=4).contains(&len),
        "delete" | "rm" => len >= 3,
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err("usage: of r2 object list|head|get|put|delete [args]".into())
    }
}

fn r2_bucket_arg(args: &[String]) -> Result<String, String> {
    let bucket = arg(args, "--bucket")
        .ok_or("r2 object commands require --bucket <name> or an object path <bucket>/<key>")?;
    valid_r2_bucket_name(bucket)?;
    Ok(bucket.to_string())
}

fn r2_object_target(args: &[String], pos: &[String]) -> Result<(String, Vec<String>), String> {
    if let Some(bucket) = arg(args, "--bucket") {
        valid_r2_bucket_name(bucket)?;
        return Ok((bucket.to_string(), pos[2..].to_vec()));
    }
    let object_path = pos
        .get(2)
        .ok_or("usage: of r2 object list|head|get|put|delete [args]")?;
    let Some((bucket, first_key)) = object_path.split_once('/') else {
        return Err(
            "r2 object commands require --bucket <name> or an object path <bucket>/<key>".into(),
        );
    };
    valid_r2_bucket_name(bucket)?;
    let mut keys = Vec::with_capacity(pos.len().saturating_sub(2));
    keys.push(first_key.to_string());
    keys.extend(pos[3..].iter().cloned());
    Ok((bucket.to_string(), keys))
}

fn bare_option(args: &[String], name: &str) -> bool {
    args.iter().any(|token| token == name)
}

fn r2_put_body(args: &[String], pos: &[String]) -> Result<Vec<u8>, String> {
    let inline = pos.get(3);
    let file = arg(args, "--file");
    let pipe = bare_option(args, "--pipe");
    let input_count =
        usize::from(inline.is_some()) + usize::from(file.is_some()) + usize::from(pipe);
    if input_count > 1 {
        return Err("use only one of an inline body, --file, or --pipe".into());
    }
    let body = match (inline, file) {
        (Some(body), None) if !pipe => body.as_bytes().to_vec(),
        (None, Some("-")) | (None, None) => {
            // `--pipe` is the explicit wrangler spelling of this same stdin
            // mode; keeping stdin as the default preserves the original `of`
            // contract and makes `--file -` unambiguous.
            let mut body = Vec::new();
            std::io::stdin()
                .read_to_end(&mut body)
                .map_err(|e| format!("read r2 object body from stdin: {e}"))?;
            body
        }
        (None, Some(path)) if !pipe => {
            std::fs::read(path).map_err(|e| format!("read r2 object file '{path}': {e}"))?
        }
        _ => unreachable!("conflicting r2 put inputs rejected above"),
    };
    if body.len() > 4 * 1024 * 1024 {
        return Err("r2 object body must be at most 4 MiB for control-plane ops".into());
    }
    Ok(body)
}

fn r2_put_payload(args: &[String], key: &str, body: Vec<u8>) -> Result<serde_json::Value, String> {
    validate_r2_key(key)?;
    use base64::Engine;
    let mut payload = serde_json::json!({
        "key": key,
        "bodyBase64": base64::engine::general_purpose::STANDARD.encode(body),
    });
    if let Some(content_type) = arg(args, "--content-type") {
        if content_type.is_empty()
            || content_type.len() > 256
            || content_type.bytes().any(|b| b < 0x20)
        {
            return Err("--content-type must be 1-256 bytes and contain no control bytes".into());
        }
        payload["contentType"] = serde_json::json!(content_type);
    }
    if let Some(raw) = arg(args, "--metadata") {
        let metadata: serde_json::Value = serde_json::from_str(raw)
            .map_err(|e| format!("--metadata must be a JSON object of string values: {e}"))?;
        let object = metadata
            .as_object()
            .ok_or("--metadata must be a JSON object of string values")?;
        if object.values().any(|v| !v.is_string()) {
            return Err("--metadata values must be strings".into());
        }
        if serde_json::to_vec(&metadata)
            .map_err(|e| e.to_string())?
            .len()
            > 4096
        {
            return Err("--metadata must be at most 4096 bytes when serialized".into());
        }
        payload["customMetadata"] = metadata;
    }
    Ok(payload)
}

fn r2_get_output(args: &[String]) -> Result<Option<String>, String> {
    let output = arg(args, "--output");
    let file = arg(args, "--file");
    let pipe = bare_option(args, "--pipe");
    let selected = usize::from(output.is_some()) + usize::from(file.is_some()) + usize::from(pipe);
    if selected > 1 {
        return Err("use only one of --output, --file, or --pipe for r2 object get".into());
    }
    if pipe {
        return Ok(Some("-".into()));
    }
    Ok(output.or(file).map(str::to_string))
}

fn print_r2_get_result(result: &serde_json::Value, output: Option<&str>) -> Result<(), String> {
    let Some(output) = output else {
        print_json(result);
        return Ok(());
    };
    if result.get("found").and_then(|v| v.as_bool()) != Some(true) {
        print_json(result);
        return Ok(());
    }
    let encoded = result
        .get("bodyBase64")
        .and_then(|v| v.as_str())
        .ok_or("plane R2_GET result has no bodyBase64")?;
    use base64::Engine;
    let body = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|e| format!("decode plane R2_GET bodyBase64: {e}"))?;
    if output == "-" {
        use std::io::Write;
        let mut stdout = std::io::stdout().lock();
        stdout
            .write_all(&body)
            .and_then(|()| stdout.flush())
            .map_err(|e| format!("write r2 object body to stdout: {e}"))?;
        return Ok(());
    }
    let path = Path::new(output);
    of_securefs::atomic_write(path, &body, 0o600)
        .map_err(|e| format!("write r2 object output '{output}': {e}"))?;
    let mut sanitized = result.clone();
    if let Some(object) = sanitized.as_object_mut() {
        object.remove("body");
        object.remove("bodyBase64");
        object.insert("output".into(), serde_json::json!(output));
        object.insert("bytesWritten".into(), serde_json::json!(body.len()));
    }
    print_json(&sanitized);
    Ok(())
}

async fn cmd_r2_object(args: &[String], pos: &[String]) -> Result<(), String> {
    let action = pos.get(1).map(String::as_str).unwrap_or("");
    validate_r2_object_arity(action, pos.len())?;
    let list_action = matches!(action, "list" | "ls");
    let allowed: &[&str] = match action {
        "list" | "ls" => &[
            "--bucket",
            "--prefix",
            "--cursor",
            "--limit",
            "--delimiter",
            "--wait-ms",
        ],
        "head" => &["--bucket", "--wait-ms"],
        "get" => &["--bucket", "--output", "--file", "--pipe", "--wait-ms"],
        "put" => &[
            "--bucket",
            "--file",
            "--pipe",
            "--content-type",
            "--metadata",
            "--wait-ms",
        ],
        "delete" | "rm" => &["--bucket", "--wait-ms"],
        _ => return Err("usage: of r2 object list|head|get|put|delete [args]".into()),
    };
    let usage_action = if list_action { "list" } else { action };
    validate_resource_action_options(args, allowed, &format!("of r2 object {usage_action}"))?;
    let options = r2_option_args(args);
    let (bucket, operands) = if list_action {
        (r2_bucket_arg(options)?, Vec::new())
    } else {
        r2_object_target(options, pos)?
    };
    let output = if action == "get" {
        r2_get_output(options)?
    } else {
        None
    };
    if output.as_deref() == Some("-") && json_mode(options) {
        return Err(
            "--json cannot be combined with raw object output (--output -, --file -, or --pipe)"
                .into(),
        );
    }
    let (client, cell, _team) = plane_context(options).await?;
    let wait_ms = cell_op_wait_ms(options)?;
    match action {
        "list" | "ls" => {
            let mut payload = serde_json::json!({});
            if let Some(prefix) = arg(options, "--prefix") {
                if prefix.len() > 1024 || prefix.bytes().any(|b| b == 0) {
                    return Err("--prefix must be at most 1024 bytes and contain no NUL".into());
                }
                payload["prefix"] = serde_json::json!(prefix);
            }
            if let Some(cursor) = arg(options, "--cursor") {
                if cursor.len() > 1024 || cursor.bytes().any(|b| b == 0) {
                    return Err("--cursor must be at most 1024 bytes and contain no NUL".into());
                }
                payload["cursor"] = serde_json::json!(cursor);
            }
            if let Some(delimiter) = arg(options, "--delimiter") {
                if delimiter.is_empty() || delimiter.len() > 16 || delimiter.bytes().any(|b| b == 0)
                {
                    return Err("--delimiter must be 1-16 bytes and contain no NUL".into());
                }
                payload["delimiter"] = serde_json::json!(delimiter);
            }
            if let Some(limit) = num_flag::<u16>(options, "--limit")? {
                if limit == 0 || limit > 1000 {
                    return Err("--limit must be 1-1000".into());
                }
                payload["limit"] = serde_json::json!(limit);
            }
            print_json(&r2_cell_op(&client, &cell, &bucket, "R2_LIST", payload, wait_ms).await?);
        }
        "head" | "get" => {
            let key = operands.first().expect("head/get target checked");
            validate_r2_key(key)?;
            let kind = if action == "head" {
                "R2_HEAD"
            } else {
                "R2_GET"
            };
            let result = r2_cell_op(
                &client,
                &cell,
                &bucket,
                kind,
                serde_json::json!({"key": key}),
                wait_ms,
            )
            .await?;
            if action == "get" {
                print_r2_get_result(&result, output.as_deref())?;
            } else {
                print_json(&result);
            }
        }
        "put" => {
            let key = operands.first().expect("put target checked");
            let body = r2_put_body(options, pos)?;
            let payload = r2_put_payload(options, key, body)?;
            print_json(&r2_cell_op(&client, &cell, &bucket, "R2_PUT", payload, wait_ms).await?);
        }
        "delete" | "rm" => {
            if operands.len() > 1000 {
                return Err("r2 object delete accepts at most 1000 keys".into());
            }
            let mut seen = std::collections::BTreeSet::new();
            for key in &operands {
                validate_r2_key(key)?;
                if !seen.insert(key) {
                    return Err(format!("duplicate r2 object key '{key}'"));
                }
            }
            print_json(
                &r2_cell_op(
                    &client,
                    &cell,
                    &bucket,
                    "R2_DELETE",
                    serde_json::json!({"keys": operands}),
                    wait_ms,
                )
                .await?,
            );
        }
        _ => unreachable!("r2 object arity validation rejects unknown actions"),
    }
    Ok(())
}

const D1_VALUE_OPTIONS: &[&str] = &[
    "--profile",
    "--database-id",
    "--sql",
    "--command",
    "--file",
    "--params",
    "--migration",
    "--config",
    "--env",
    "--expected-epoch",
    "--expected-lsn",
    "--generation",
    "--writer-addr",
    "--reason",
    "--at",
    "--timestamp",
    "--bookmark",
    "--wait-ms",
    "--mode",
    "--table",
    "--output",
    "--format",
    "--null-value",
];
const D1_BARE_OPTIONS: &[&str] = &["--json", "--yes", "--dry-run", "--null-empty"];
const D1_REPEATABLE_OPTIONS: &[&str] = &["--migration", "--table"];

fn d1_option_args(args: &[String]) -> &[String] {
    resource_option_args(args)
}

fn validate_d1_option_syntax(args: &[String]) -> Result<(), String> {
    validate_resource_option_syntax_repeatable(
        args,
        D1_VALUE_OPTIONS,
        D1_BARE_OPTIONS,
        "d1",
        D1_REPEATABLE_OPTIONS,
    )
}

fn utf16_units(value: &str) -> usize {
    // Plane zod string lengths use JavaScript UTF-16 code-unit semantics.
    value.encode_utf16().count()
}

fn valid_d1_database_id(value: &str) -> Result<(), String> {
    if value.len() == 26
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        Ok(())
    } else {
        Err("d1 database id must be the server-minted 26-character lowercase id".into())
    }
}

async fn d1_database_id(
    args: &[String],
    pos: &[String],
    pos_index: usize,
    client: &of_local::plane::PlaneClient,
    base: &str,
    team: &str,
) -> Result<String, String> {
    let positional_id = pos.get(pos_index);
    let explicit = arg(args, "--database-id");
    match (positional_id, explicit) {
        (Some(_), Some(_)) => {
            Err("use either the positional database or --database-id, not both".into())
        }
        (None, None) => Err("d1 command requires <name|database-id> or --database-id <id>".into()),
        (None, Some(id)) => {
            valid_d1_database_id(id)?;
            Ok(id.to_string())
        }
        (Some(wanted), None) => {
            let list = resource_list(client, &format!("{base}?teamId={team}")).await?;
            of_local::plane::resolve_named_resource(
                &list,
                "databases",
                "database_id",
                "name",
                wanted,
            )
        }
    }
}

fn validate_d1_plane_body(operation: &str, body: &serde_json::Value) -> Result<(), String> {
    let body_len = serde_json::to_vec(body)
        .map_err(|e| format!("serialize d1 {operation} request: {e}"))?
        .len();
    if body_len > PLANE_JSON_BODY_MAX_BYTES {
        return Err(format!(
            "d1 {operation} request is {body_len} bytes; plane JSON body limit is {PLANE_JSON_BODY_MAX_BYTES} bytes"
        ));
    }
    Ok(())
}

async fn d1_scoped_op(
    client: &of_local::plane::PlaneClient,
    cell: &str,
    database_id: &str,
    operation: &str,
    body: serde_json::Value,
    wait_ms: u64,
    kind: &str,
) -> Result<serde_json::Value, String> {
    let db = of_local::plane::id_segment(database_id)?;
    validate_d1_plane_body(operation, &body)?;
    let submitted = client
        .post(
            &format!("/api/v1/cells/{cell}/d1/databases/{db}/{operation}"),
            body,
        )
        .await?;
    let op_id = submitted
        .get("opId")
        .or_else(|| submitted.get("id"))
        .and_then(|v| v.as_str())
        .ok_or("plane response has no op id")?;
    wait_plane_op(client, cell, op_id, wait_ms, "d1", kind).await
}

fn read_bounded_utf8(
    mut reader: impl std::io::Read,
    max_bytes: usize,
    label: &str,
) -> Result<String, String> {
    let mut bytes = Vec::new();
    reader
        .by_ref()
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {label}: {e}"))?;
    if bytes.len() > max_bytes {
        return Err(format!(
            "{label} exceeds the {max_bytes}-byte input bound before validation"
        ));
    }
    String::from_utf8(bytes).map_err(|e| format!("{label} must be valid UTF-8: {e}"))
}

fn read_bounded_file_utf8(path: &Path, max_bytes: usize, label: &str) -> Result<String, String> {
    let file =
        std::fs::File::open(path).map_err(|e| format!("read {label} '{}': {e}", path.display()))?;
    read_bounded_utf8(file, max_bytes, label)
}

fn read_bounded_stdin_utf8(max_bytes: usize, label: &str) -> Result<String, String> {
    read_bounded_utf8(std::io::stdin().lock(), max_bytes, label)
}

fn d1_sql_input_inner(args: &[String], allow_command_alias: bool) -> Result<String, String> {
    let sql_flag = arg(args, "--sql");
    let command = if allow_command_alias {
        arg(args, "--command")
    } else {
        None
    };
    let file = arg(args, "--file");
    if sql_flag.is_some() && command.is_some() {
        return Err("use either --sql or --command, not both".into());
    }
    let inline = sql_flag.or(command);
    let sql = match (inline, file) {
        (Some(_), Some(_)) if allow_command_alias => {
            return Err("use either --sql/--command or --file, not both".into())
        }
        (Some(_), Some(_)) => return Err("use either --sql or --file, not both".into()),
        (Some(sql), None) => sql.to_string(),
        (None, Some("-")) | (None, None) => {
            read_bounded_stdin_utf8(PLANE_JSON_BODY_MAX_BYTES, "d1 sql from stdin")?
        }
        (None, Some(path)) => {
            read_bounded_file_utf8(Path::new(path), PLANE_JSON_BODY_MAX_BYTES, "d1 sql file")?
        }
    };
    if sql.is_empty() || utf16_units(&sql) > 100 * 1024 {
        return Err("d1 sql must be 1 to 102400 UTF-16 code units".into());
    }
    Ok(sql)
}

fn d1_sql_input(args: &[String]) -> Result<String, String> {
    d1_sql_input_inner(args, true)
}

fn analytics_sql_input(args: &[String]) -> Result<String, String> {
    d1_sql_input_inner(args, false)
}

fn validate_d1_param_value(value: &serde_json::Value, index: usize) -> Result<(), String> {
    match value {
        serde_json::Value::Null | serde_json::Value::Number(_) | serde_json::Value::String(_) => {
            Ok(())
        }
        serde_json::Value::Array(items) => {
            for (byte_index, item) in items.iter().enumerate() {
                let valid = item
                    .as_u64()
                    .is_some_and(|byte| byte <= u8::MAX as u64);
                if !valid {
                    return Err(format!(
                        "--params[{index}][{byte_index}] must be an integer byte 0-255 (D1 array parameters are blobs)"
                    ));
                }
            }
            Ok(())
        }
        _ => Err(format!(
            "--params[{index}] must be null, a number, a string, or a byte array; booleans and objects are not D1 parameters"
        )),
    }
}

fn d1_params_payload(args: &[String]) -> Result<Option<serde_json::Value>, String> {
    let Some(raw) = arg(args, "--params") else {
        return Ok(None);
    };
    let params: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("--params must be a JSON array: {e}"))?;
    let values = params.as_array().ok_or("--params must be a JSON array")?;
    if values.len() > 100 {
        return Err("--params accepts at most 100 values".into());
    }
    for (index, value) in values.iter().enumerate() {
        validate_d1_param_value(value, index)?;
    }
    Ok(Some(params))
}

fn repeated_flag<'a>(args: &'a [String], flag: &str) -> Result<Vec<&'a str>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let token = args[i].as_str();
        if token == flag {
            let value = args
                .get(i + 1)
                .map(String::as_str)
                .filter(|v| !v.starts_with("--"))
                .ok_or_else(|| format!("{flag} requires a value"))?;
            out.push(value);
            i += 2;
            continue;
        }
        if let Some(value) = token.strip_prefix(&format!("{flag}=")) {
            if value.is_empty() {
                return Err(format!("{flag} requires a value"));
            }
            out.push(value);
        }
        i += 1;
    }
    Ok(out)
}

fn validate_d1_migration(value: &serde_json::Value) -> Result<(String, String), String> {
    let object = value
        .as_object()
        .ok_or("each d1 migration must be an object with name and sql")?;
    if object.keys().any(|k| k != "name" && k != "sql") {
        return Err("each d1 migration may only contain name and sql".into());
    }
    let name = object
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or("d1 migration name must be a string")?;
    let sql = object
        .get("sql")
        .and_then(|v| v.as_str())
        .ok_or("d1 migration sql must be a string")?;
    if name.is_empty() || name.len() > 200 {
        return Err("d1 migration name must be 1-200 bytes".into());
    }
    if sql.is_empty() || utf16_units(sql) > 262_144 {
        return Err("d1 migration sql must be 1 to 262144 UTF-16 code units".into());
    }
    Ok((name.to_string(), sql.to_string()))
}

fn validate_d1_migrations_inner(
    values: Vec<serde_json::Value>,
    allow_empty: bool,
) -> Result<Vec<serde_json::Value>, String> {
    if (!allow_empty && values.is_empty()) || values.len() > 512 {
        return Err("d1 migrations apply accepts 1-512 migrations".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let (name, sql) = validate_d1_migration(&value)?;
        if !seen.insert(name.clone()) {
            return Err(format!("duplicate d1 migration name '{name}'"));
        }
        out.push(serde_json::json!({"name": name, "sql": sql}));
    }
    Ok(out)
}

fn validate_d1_migrations(
    values: Vec<serde_json::Value>,
) -> Result<Vec<serde_json::Value>, String> {
    validate_d1_migrations_inner(values, false)
}

fn validate_discovered_d1_migrations(
    values: Vec<serde_json::Value>,
) -> Result<Vec<serde_json::Value>, String> {
    validate_d1_migrations_inner(values, true)
}

fn explicit_d1_migrations_input(args: &[String]) -> Result<Option<Vec<serde_json::Value>>, String> {
    let file = arg(args, "--file");
    let entries = repeated_flag(args, "--migration")?;
    if file.is_some() && !entries.is_empty() {
        return Err("use either --file or repeated --migration, not both".into());
    }
    if entries.len() > 512 {
        return Err("d1 migrations apply accepts 1-512 migrations".into());
    }
    if !entries.is_empty() {
        let mut values = Vec::with_capacity(entries.len());
        for spec in entries {
            let (name, path) = spec
                .split_once('=')
                .ok_or("--migration must use <name=path>")?;
            if name.is_empty() || path.is_empty() {
                return Err("--migration must use non-empty <name=path>".into());
            }
            let sql = if path == "-" {
                read_bounded_stdin_utf8(PLANE_JSON_BODY_MAX_BYTES, "d1 migration from stdin")?
            } else {
                read_bounded_file_utf8(
                    Path::new(path),
                    PLANE_JSON_BODY_MAX_BYTES,
                    "d1 migration file",
                )?
            };
            values.push(serde_json::json!({"name": name, "sql": sql}));
        }
        return validate_d1_migrations(values).map(Some);
    }
    let Some(path) = file else {
        return Ok(None);
    };
    let raw = if path == "-" {
        read_bounded_stdin_utf8(PLANE_JSON_BODY_MAX_BYTES, "d1 migrations JSON from stdin")?
    } else {
        read_bounded_file_utf8(
            Path::new(path),
            PLANE_JSON_BODY_MAX_BYTES,
            "d1 migrations file",
        )?
    };
    let parsed: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("d1 migrations input must be a JSON array: {e}"))?;
    let values = parsed
        .as_array()
        .ok_or("d1 migrations input must be a JSON array")?
        .clone();
    validate_d1_migrations(values).map(Some)
}

fn d1_migrations_from_project(
    args: &[String],
    database_ref: &str,
) -> Result<(PathBuf, Vec<serde_json::Value>), String> {
    let cwd = std::env::current_dir().map_err(|e| format!("resolve current directory: {e}"))?;
    let (_config, resolved, _shadowed) =
        of_local::load_wrangler_project_config(&cwd, arg(args, "--config"), arg(args, "--env"))
            .map_err(|e| {
                format!("{e}; run inside a worker project or pass --file/--migration explicitly")
            })?;
    let layout = of_local::resolve_d1_migrations_config(&cwd, &resolved, database_ref)
        .map_err(|e| e.to_string())?;
    let files = of_local::discover_d1_migration_files(&layout).map_err(|e| e.to_string())?;
    let dir = layout.migrations_dir.clone();
    let mut migrations = Vec::with_capacity(files.len());
    for file in files {
        let sql =
            read_bounded_file_utf8(&file.path, PLANE_JSON_BODY_MAX_BYTES, "d1 migration file")?;
        if sql.trim().is_empty() {
            continue;
        }
        migrations.push(serde_json::json!({"name": file.name, "sql": sql}));
    }
    let migrations = validate_discovered_d1_migrations(migrations)?;
    Ok((dir, migrations))
}

async fn d1_database_config_ref(
    pos: &[String],
    pos_index: usize,
    client: &of_local::plane::PlaneClient,
    base: &str,
    team: &str,
    database_id: &str,
) -> Result<String, String> {
    if let Some(wanted) = pos.get(pos_index) {
        if !(wanted.len() == 26
            && wanted
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
        {
            return Ok(wanted.clone());
        }
    }
    let list = resource_list(client, &format!("{base}?teamId={team}")).await?;
    let name = list
        .get("databases")
        .and_then(|v| v.as_array())
        .and_then(|databases| {
            databases
                .iter()
                .find(|row| row.get("database_id").and_then(|v| v.as_str()) == Some(database_id))
        })
        .and_then(|row| row.get("name"))
        .and_then(|v| v.as_str());
    Ok(name.unwrap_or(database_id).to_string())
}

fn d1_promote_payload(args: &[String]) -> Result<serde_json::Value, String> {
    let epoch = num_flag::<u64>(args, "--expected-epoch")?;
    let lsn = num_flag::<u64>(args, "--expected-lsn")?;
    if epoch.is_some() != lsn.is_some() {
        return Err("--expected-epoch and --expected-lsn must be supplied together".into());
    }
    let mut payload = serde_json::json!({});
    if let (Some(epoch), Some(lsn)) = (epoch, lsn) {
        if epoch == 0 || lsn == 0 {
            return Err("--expected-epoch and --expected-lsn must be at least 1".into());
        }
        if epoch > 9_007_199_254_740_991 || lsn > 9_007_199_254_740_991 {
            return Err("--expected-epoch and --expected-lsn must be JSON safe integers".into());
        }
        payload["expectedEpoch"] = serde_json::json!(epoch);
        payload["expectedLsn"] = serde_json::json!(lsn);
    }
    if let Some(generation) = arg(args, "--generation") {
        let ok = generation.len() == 44
            && generation.starts_with("gen-")
            && generation.ends_with(".sqlite")
            && generation.as_bytes()[20] == b'-'
            && generation[4..20]
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            && generation[21..37]
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
        if !ok {
            return Err(
                "--generation must be gen-<16 lowercase hex>-<16 lowercase hex>.sqlite".into(),
            );
        }
        payload["generation"] = serde_json::json!(generation);
    }
    if let Some(addr) = arg(args, "--writer-addr") {
        let ok = !addr.is_empty()
            && utf16_units(addr) <= 256
            && !addr.ends_with('/')
            && !addr.chars().any(char::is_whitespace)
            && (addr.starts_with("http://") || addr.starts_with("https://"));
        if !ok {
            return Err(
                "--writer-addr must be an http(s) URL without whitespace or trailing slash".into(),
            );
        }
        payload["writerAddr"] = serde_json::json!(addr);
    }
    if let Some(reason) = arg(args, "--reason") {
        if reason.is_empty() || utf16_units(reason) > 200 {
            return Err("--reason must be 1-200 UTF-16 code units".into());
        }
        payload["reason"] = serde_json::json!(reason);
    }
    Ok(payload)
}

fn d1_timestamp_ms(raw: &str) -> Result<u64, String> {
    let ms = if raw.bytes().all(|b| b.is_ascii_digit()) {
        let seconds = raw
            .parse::<u64>()
            .map_err(|e| format!("--timestamp unix seconds: {e}"))?;
        seconds
            .checked_mul(1000)
            .ok_or("--timestamp is outside the unix-milliseconds range")?
    } else {
        chrono::DateTime::parse_from_rfc3339(raw)
            .map_err(|e| format!("--timestamp must be unix seconds or RFC3339: {e}"))?
            .timestamp_millis()
            .try_into()
            .map_err(|_| "--timestamp must not be before the unix epoch".to_string())?
    };
    if ms == 0 || ms > 9_007_199_254_740_991 {
        return Err(
            "--timestamp must resolve to a positive unix-milliseconds JSON safe integer".into(),
        );
    }
    Ok(ms)
}

fn d1_time_travel_payload(args: &[String]) -> Result<serde_json::Value, String> {
    let at = num_flag::<u64>(args, "--at")?;
    let timestamp = arg(args, "--timestamp");
    let bookmark = arg(args, "--bookmark");
    if usize::from(at.is_some())
        + usize::from(timestamp.is_some())
        + usize::from(bookmark.is_some())
        != 1
    {
        return Err(
            "use exactly one of --at <unix-ms>, --timestamp <unix-s|rfc3339>, or --bookmark <bookmark>"
                .into(),
        );
    }
    let mut payload = serde_json::json!({});
    if let Some(ms) = at {
        if ms == 0 || ms > 9_007_199_254_740_991 {
            return Err("--at must be a positive unix-milliseconds JSON safe integer".into());
        }
        payload["atMs"] = serde_json::json!(ms);
    }
    if let Some(raw) = timestamp {
        payload["atMs"] = serde_json::json!(d1_timestamp_ms(raw)?);
    }
    if let Some(bm) = bookmark {
        if bm.is_empty() || utf16_units(bm) > 512 {
            return Err("--bookmark must be 1-512 UTF-16 code units".into());
        }
        payload["bookmark"] = serde_json::json!(bm);
    }
    if args.iter().any(|a| a == "--dry-run") {
        payload["dryRun"] = serde_json::json!(true);
    }
    Ok(payload)
}

fn validate_d1_action_options(args: &[String], pos: &[String], action: &str) -> Result<(), String> {
    let usage = "usage: of d1 query|execute|migrations list|status|apply|create|promote|promotions|stats|info|time-travel|export|import <name|database-id> [args]";
    let allowed: &[&str] = match action {
        "query" | "execute" => &[
            "--database-id",
            "--sql",
            "--command",
            "--file",
            "--params",
            "--wait-ms",
        ],
        "migrations" => match pos.get(1).map(String::as_str).unwrap_or("") {
            "apply" => &[
                "--database-id",
                "--file",
                "--migration",
                "--config",
                "--env",
                "--wait-ms",
            ],
            "list" | "ls" | "status" => &["--database-id"],
            "create" => &["--config", "--env"],
            _ => return Err(usage.into()),
        },
        "promote" => &[
            "--database-id",
            "--expected-epoch",
            "--expected-lsn",
            "--generation",
            "--writer-addr",
            "--reason",
            "--wait-ms",
        ],
        "time-travel" => &[
            "--database-id",
            "--at",
            "--timestamp",
            "--bookmark",
            "--dry-run",
            "--wait-ms",
        ],
        "promotions" | "stats" | "info" => &["--database-id"],
        "export" => &[
            "--database-id",
            "--mode",
            "--table",
            "--output",
            "--wait-ms",
        ],
        "import" => &[
            "--database-id",
            "--file",
            "--wait-ms",
            "--format",
            "--table",
            "--null-value",
            "--null-empty",
        ],
        _ => return Err(usage.into()),
    };
    validate_resource_action_options(args, allowed, usage)
}

fn validate_d1_arity(args: &[String], pos: &[String], action: &str) -> Result<(), String> {
    let database_position = usize::from(arg(args, "--database-id").is_none());
    let ok = match action {
        "query" | "execute" => pos.len() == 1 + database_position,
        "promote" | "promotions" | "stats" | "info" | "time-travel" | "export" | "import" => {
            pos.len() == 1 + database_position
        }
        "migrations" => {
            if pos.get(1).is_some_and(|v| v == "create") {
                pos.len() == 4 && arg(args, "--database-id").is_none()
            } else {
                pos.len() == 2 + database_position
                    && pos
                        .get(1)
                        .is_some_and(|v| matches!(v.as_str(), "apply" | "list" | "ls" | "status"))
            }
        }
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err("usage: of d1 query|execute|migrations list|status|apply|create|promote|promotions|stats|info|time-travel <name|database-id> [args]".into())
    }
}

fn d1_migration_create(args: &[String], pos: &[String]) -> Result<(), String> {
    let database_ref = pos.get(2).expect("arity checked");
    let message = pos.get(3).expect("arity checked");
    if message.is_empty() || message.len() > 160 || message.chars().any(char::is_control) {
        return Err(
            "migration message must be 1-160 bytes and contain no control characters".into(),
        );
    }
    let migration_name = message.replace(' ', "_");
    if migration_name.contains('/') || migration_name.contains('\\') {
        return Err("migration message must not contain a path separator ('/' or '\\')".into());
    }
    let cwd = std::env::current_dir().map_err(|e| format!("resolve current directory: {e}"))?;
    let (_config, resolved, _shadowed) =
        of_local::load_wrangler_project_config(&cwd, arg(args, "--config"), arg(args, "--env"))
            .map_err(|e| format!("{e}; run inside a worker project"))?;
    let layout = of_local::resolve_d1_migrations_config_for_create(&cwd, &resolved, database_ref)
        .map_err(|e| e.to_string())?;
    let files = of_local::discover_d1_migration_files(&layout).map_err(|e| e.to_string())?;
    let number = of_local::next_d1_migration_number(&files);
    let file_name = format!("{number:04}_{migration_name}.sql");
    if file_name.len() > 200 {
        return Err("created migration name would exceed the 200-byte migration limit".into());
    }
    if !of_local::d1_migration_create_matches(&layout, &file_name) {
        return Err(format!(
            "created top-level migration '{file_name}' does not match migrations_pattern '{}'; use the ORM's generator or change the pattern to top-level *.sql files",
            layout.pattern
        ));
    }
    std::fs::create_dir_all(&layout.migrations_dir).map_err(|e| {
        format!(
            "create migrations directory '{}': {e}",
            layout.migrations_dir.display()
        )
    })?;
    let path = layout.migrations_dir.join(&file_name);
    let timestamp = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let header = format!("-- Migration number: {number:04} \t {timestamp}\n");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| format!("create migration file '{}': {e}", path.display()))?;
    use std::io::Write;
    file.write_all(header.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write migration file '{}': {e}", path.display()))?;
    print_json(&serde_json::json!({
        "created": true,
        "migration": {
            "name": file_name,
            "number": number,
            "path": path.display().to_string(),
        },
        "migrationsDir": layout.migrations_dir.display().to_string(),
    }));
    Ok(())
}

/// RFC 3986 unreserved-byte query encoding. Table/column names may be
/// unicode; percent-encoding always operates on their UTF-8 bytes.
fn query_escape(value: &str) -> String {
    let mut out = String::new();
    for b in value.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(*b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Validate CSV-specific `of d1 import` flags. The return is
/// `(table, null_marker)`; `Some("")` is the explicit empty-field-as-NULL
/// mode, while `None` means CSV fields are never reinterpreted as NULL.
fn d1_csv_import_options(args: &[String]) -> Result<Option<(String, Option<String>)>, String> {
    let format = arg(args, "--format").unwrap_or("sql");
    let tables = repeated_flag(args, "--table")?;
    if format != "csv" {
        if format != "sql" {
            return Err("--format must be sql or csv".into());
        }
        if !tables.is_empty()
            || arg(args, "--null-value").is_some()
            || args.iter().any(|a| a == "--null-empty")
        {
            return Err("--table, --null-value and --null-empty require --format csv".into());
        }
        return Ok(None);
    }
    if tables.len() > 1 {
        return Err("--table may be supplied at most once for CSV import".into());
    }
    let table = tables
        .first()
        .copied()
        .ok_or("--format csv requires --table <existing-table>")?;
    if table.is_empty() || utf16_units(table) > 256 || table.contains('\0') {
        return Err("--table must be 1-256 UTF-16 code units and contain no NUL".into());
    }
    let marker_value = arg(args, "--null-value");
    let null_empty = args.iter().any(|a| a == "--null-empty");
    if marker_value.is_some() && null_empty {
        return Err("use either --null-value or --null-empty, not both".into());
    }
    let marker = if null_empty {
        Some(String::new())
    } else {
        marker_value.map(str::to_string)
    };
    if let Some(value) = &marker {
        if utf16_units(value) > 128 {
            return Err("--null-value must be at most 128 UTF-16 code units".into());
        }
    }
    Ok(Some((table.to_string(), marker)))
}

/// Verify the plane's attestation of the raw CSV bytes it consumed. Unlike
/// SQL import, the artifact digest itself covers server-generated SQL, so the
/// client cannot recompute it; inputSha256/inputBytes are the fail-closed
/// transport check for the bytes the client did upload.
fn verify_csv_input_attestation(
    uploaded: &serde_json::Value,
    local_sha256: &str,
    local_bytes: u64,
) -> Result<(), String> {
    let attested_sha = uploaded
        .get("inputSha256")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let attested_bytes = uploaded
        .get("inputBytes")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if attested_sha != local_sha256 || attested_bytes != local_bytes {
        return Err(
            "CSV conversion input attestation mismatch: the plane consumed different bytes than were sent; refusing to execute"
                .into(),
        );
    }
    Ok(())
}

// Fail closed when the plane's upload attestation disagrees with the
// digest the client computed locally: the bytes were torn in transit and
// the script must never execute. The op body itself carries only the asset
// id -- sha256/bytes are re-read server-side from the artifact row so a
// client can never attest to bytes it did not upload.
fn verify_import_upload_attestation(
    uploaded: &serde_json::Value,
    local_sha256: &str,
    local_bytes: u64,
) -> Result<(), String> {
    let attested_sha = uploaded
        .get("sha256")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let attested_bytes = uploaded.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0);
    if attested_sha != local_sha256 || attested_bytes != local_bytes {
        return Err(
            "import asset upload attestation mismatch — the plane stored different bytes than were sent; refusing to execute"
                .into(),
        );
    }
    Ok(())
}

async fn cmd_d1_data(args: &[String], pos: &[String]) -> Result<(), String> {
    let action = pos.first().map(String::as_str).unwrap_or("");
    let options = d1_option_args(args);
    validate_d1_arity(options, pos, action)?;
    validate_d1_action_options(options, pos, action)?;
    if action == "migrations" && pos.get(1).is_some_and(|v| v == "create") {
        return d1_migration_create(options, pos);
    }
    let (client, cell, team) = plane_context(options).await?;
    let base = format!("/api/v1/cells/{cell}/d1/databases");
    let db_pos = if action == "migrations" { 2 } else { 1 };
    let database_id = d1_database_id(options, pos, db_pos, &client, &base, &team).await?;
    let db_seg = of_local::plane::id_segment(&database_id)?;
    match action {
        "query" | "execute" => {
            let sql = d1_sql_input(options)?;
            let mut body = serde_json::json!({"sql": sql});
            if let Some(params) = d1_params_payload(options)? {
                body["params"] = params;
            }
            let wait_ms = cell_op_wait_ms(options)?;
            let result = d1_scoped_op(
                &client,
                &cell,
                &database_id,
                "query",
                body,
                wait_ms,
                "EXECUTE",
            )
            .await?;
            if result.get("success") == Some(&serde_json::json!(false)) {
                let detail = result
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("D1 query failed");
                let code = result.get("code").and_then(|v| v.as_str());
                return Err(match code {
                    Some(code) => format!("d1 EXECUTE failed ({code}): {detail}"),
                    None => format!("d1 EXECUTE failed: {detail}"),
                });
            }
            print_json(&result);
        }
        "migrations" => {
            let subaction = pos.get(1).map(String::as_str).unwrap_or("");
            if matches!(subaction, "list" | "ls") {
                print_json(&client.get(&format!("{base}/{db_seg}/migrations")).await?);
            } else if subaction == "status" {
                print_json(
                    &client
                        .get(&format!("{base}/{db_seg}/migrations/status"))
                        .await?,
                );
            } else {
                let migrations = match explicit_d1_migrations_input(options)? {
                    Some(migrations) => migrations,
                    None => {
                        let database_ref = d1_database_config_ref(
                            pos,
                            db_pos,
                            &client,
                            &base,
                            &team,
                            &database_id,
                        )
                        .await?;
                        let (dir, migrations) = d1_migrations_from_project(options, &database_ref)?;
                        if migrations.is_empty() {
                            print_json(&serde_json::json!({
                                "status": "NOOP",
                                "reason": "no migrations found",
                                "migrationsDir": dir.display().to_string(),
                            }));
                            return Ok(());
                        }
                        migrations
                    }
                };
                let wait_ms = cell_op_wait_ms(options)?;
                let submit_body = serde_json::json!({"migrations": migrations});
                validate_d1_plane_body("migrations", &submit_body)?;
                // The plane deduplicates an identical in-flight migration set
                // on the database row and filters already-ledgered names, so a
                // transport retry cannot apply the same migration twice.
                let submitted = client
                    .post_idempotent(&format!("{base}/{db_seg}/migrations"), submit_body)
                    .await?;
                if submitted.get("status").and_then(|v| v.as_str()) == Some("NOOP") {
                    print_json(&submitted);
                    return Ok(());
                }
                let op_id = submitted
                    .get("opId")
                    .or_else(|| submitted.get("id"))
                    .and_then(|v| v.as_str())
                    .ok_or("plane response has no op id")?;
                let mut result =
                    wait_plane_op(&client, &cell, op_id, wait_ms, "d1", "MIGRATIONS_APPLY").await?;
                if let (Some(object), Some(already)) = (
                    result.as_object_mut(),
                    submitted.get("alreadyApplied").and_then(|v| v.as_array()),
                ) {
                    if !already.is_empty() {
                        object.insert(
                            "alreadyApplied".into(),
                            serde_json::Value::Array(already.clone()),
                        );
                    }
                }
                print_json(&result);
            }
        }
        "promote" => {
            let body = d1_promote_payload(options)?;
            let wait_ms = cell_op_wait_ms(options)?;
            print_json(
                &d1_scoped_op(
                    &client,
                    &cell,
                    &database_id,
                    "promote",
                    body,
                    wait_ms,
                    "PROMOTE",
                )
                .await?,
            );
        }
        "time-travel" => {
            let body = d1_time_travel_payload(options)?;
            let wait_ms = cell_op_wait_ms(options)?;
            print_json(
                &d1_scoped_op(
                    &client,
                    &cell,
                    &database_id,
                    "time-travel",
                    body,
                    wait_ms,
                    "TIME_TRAVEL",
                )
                .await?,
            );
        }
        "promotions" => {
            print_json(&client.get(&format!("{base}/{db_seg}/promotions")).await?);
        }
        "stats" => {
            print_json(&client.get(&format!("{base}/{db_seg}/stats")).await?);
        }
        "info" => {
            let detail = client.get(&format!("{base}/{db_seg}")).await?;
            let stats = client.get(&format!("{base}/{db_seg}/stats")).await?;
            let database = detail.get("database").cloned().unwrap_or(detail);
            print_json(&serde_json::json!({"database": database, "stats": stats}));
        }
        "export" => {
            // M3a: strict flag validation BEFORE the op exists server-side —
            // a typo must never mint an op the user did not mean.
            let mode = match arg(options, "--mode") {
                None => "full",
                Some(m) if matches!(m, "full" | "schema" | "data") => m,
                Some(_) => return Err("--mode must be full, schema, or data".into()),
            };
            let tables: Vec<&str> = repeated_flag(options, "--table")?;
            if tables.len() > 256 {
                return Err("--table may repeat at most 256 times".into());
            }
            for t in &tables {
                if t.is_empty() || t.len() > 256 {
                    return Err("--table names must be 1-256 bytes".into());
                }
            }
            {
                let mut seen = std::collections::HashSet::new();
                if tables.iter().any(|t| !seen.insert(t)) {
                    return Err("duplicate --table values".into());
                }
            }
            let output = arg(options, "--output");
            let mut body = serde_json::json!({"mode": mode});
            if !tables.is_empty() {
                body["tables"] = serde_json::json!(tables);
            }
            let wait_ms = cell_op_wait_ms(options)?;
            let result = d1_scoped_op(
                &client,
                &cell,
                &database_id,
                "export",
                body,
                wait_ms,
                "EXPORT",
            )
            .await?;
            if result.get("success") == Some(&serde_json::json!(false)) {
                let detail = result
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("D1 export failed");
                return Err(format!("d1 EXPORT failed: {detail}"));
            }
            let sha256 = result
                .get("sha256")
                .and_then(|v| v.as_str())
                .ok_or("export result missing sha256")?
                .to_string();
            let bytes_declared = result
                .get("bytes")
                .and_then(|v| v.as_u64())
                .ok_or("export result missing bytes")?;
            let op_id = result
                .get("artifactRef")
                .and_then(|r| r.get("opId"))
                .and_then(|v| v.as_str())
                .ok_or("export result missing artifactRef.opId")?
                .to_string();
            // Mint the short-lived signed download URL, then fetch the
            // artifact and verify the digest BEFORE bytes touch disk/stdout.
            let dl = client
                .post(
                    &format!("{base}/{db_seg}/exports/{op_id}/download-url"),
                    serde_json::json!({}),
                )
                .await?;
            let path = dl
                .get("path")
                .or_else(|| dl.get("url"))
                .and_then(|v| v.as_str())
                .ok_or("download-url response missing path")?;
            let bytes = client.get_signed_bytes(path).await?;
            use sha2::Digest as _;
            let digest = hex::encode(sha2::Sha256::digest(&bytes));
            if digest != sha256 || bytes.len() as u64 != bytes_declared {
                return Err(
                    "export artifact digest mismatch — refusing to write torn bytes".into(),
                );
            }
            match output {
                Some("-") | None => {
                    use std::io::Write as _;
                    let mut out = std::io::stdout().lock();
                    out.write_all(&bytes)
                        .map_err(|e| format!("write export to stdout: {e}"))?;
                }
                Some(path) => {
                    of_securefs::atomic_write(Path::new(path), &bytes, 0o600)
                        .map_err(|e| format!("write export '{path}': {e}"))?;
                    print_json(&serde_json::json!({
                        "status": "DONE",
                        "output": path,
                        "bytes": bytes.len(),
                        "sha256": sha256,
                        "tables": result.get("tables").cloned().unwrap_or(serde_json::json!(0)),
                        "mode": result.get("mode").cloned().unwrap_or(serde_json::json!(mode)),
                    }));
                }
            }
        }
        "import" => {
            let csv_import = d1_csv_import_options(options)?;
            let file = match arg(options, "--file") {
                Some(f) => f,
                None => return Err("of d1 import requires --file <path|->".into()),
            };
            const IMPORT_CAP: usize = 256 * 1024 * 1024;
            let script: Vec<u8> = if file == "-" {
                let mut buf = Vec::new();
                use std::io::Read as _;
                std::io::stdin()
                    .lock()
                    .take((IMPORT_CAP + 1) as u64)
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("read import sql from stdin: {e}"))?;
                buf
            } else {
                let f = std::fs::File::open(file)
                    .map_err(|e| format!("read import file '{file}': {e}"))?;
                let mut buf = Vec::new();
                use std::io::Read as _;
                f.take((IMPORT_CAP + 1) as u64)
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("read import file '{file}': {e}"))?;
                buf
            };
            if script.is_empty() {
                return Err(if csv_import.is_some() {
                    "CSV file is empty".into()
                } else {
                    "import script is empty".into()
                });
            }
            if script.len() > IMPORT_CAP {
                return Err(format!(
                    "import input exceeds the {IMPORT_CAP}-byte transfer cap"
                ));
            }
            use sha2::Digest as _;
            let sha256 = hex::encode(sha2::Sha256::digest(&script));
            let (upload_path, content_type) = if let Some((table, null_marker)) = &csv_import {
                let mut path = format!(
                    "{base}/{db_seg}/import-assets/csv?table={}",
                    query_escape(table)
                );
                if let Some(marker) = null_marker {
                    path.push_str("&nullValue=");
                    path.push_str(&query_escape(marker));
                }
                (path, "text/csv; charset=utf-8")
            } else {
                (
                    format!("{base}/{db_seg}/import-assets"),
                    "application/octet-stream",
                )
            };
            // Upload the artifact bytes first: the op payload carries only
            // the digest-checked reference, never the script itself. In CSV
            // mode the plane converts these bytes into the SQL artifact; the
            // execution dispatch below is deliberately the unchanged IMPORT path.
            let uploaded = client
                .post_bytes(&upload_path, &script, content_type)
                .await?;
            let asset_id = uploaded
                .get("assetId")
                .and_then(|v| v.as_str())
                .ok_or("import-assets response missing assetId")?;
            // The op payload carries ONLY the asset id: the plane re-reads
            // sha256/bytes from its own artifact row so a client can never
            // attest to bytes it did not upload. What the client CAN and
            // must do is compare the plane's upload attestation against the
            // digest it computed locally — a mismatch means the bytes were
            // torn in transit and the script must never execute.
            if csv_import.is_some() {
                verify_csv_input_attestation(&uploaded, &sha256, script.len() as u64)?;
            } else {
                verify_import_upload_attestation(&uploaded, &sha256, script.len() as u64)?;
            }
            let body = serde_json::json!({
                "assetId": asset_id,
            });
            let wait_ms = cell_op_wait_ms(options)?;
            let result = d1_scoped_op(
                &client,
                &cell,
                &database_id,
                "import",
                body,
                wait_ms,
                "IMPORT",
            )
            .await?;
            if result.get("success") == Some(&serde_json::json!(false)) {
                let detail = result
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("D1 import failed");
                return Err(format!("d1 IMPORT failed: {detail}"));
            }
            let mut output = result;
            if csv_import.is_some() {
                if let Some(object) = output.as_object_mut() {
                    object.insert(
                        "csvImport".into(),
                        serde_json::json!({
                            "rows": uploaded.get("rows").cloned().unwrap_or(serde_json::json!(0)),
                            "columns": uploaded.get("columns").cloned().unwrap_or(serde_json::json!([])),
                            "inputBytes": uploaded.get("inputBytes").cloned().unwrap_or(serde_json::json!(0)),
                        }),
                    );
                }
            }
            print_json(&output);
        }
        _ => unreachable!("d1 arity validation rejects unknown actions"),
    }
    Ok(())
}

// ------------------------------------------------------------- containers
//
// Standalone container verbs over the plane REST API. The plane owns every
// mutation as a signed publish transaction, so these verbs are thin,
// strictly-validated client calls: no local state, no op waiting.
const CONTAINERS_USAGE: &str = concat!(
    "usage: of containers list|info <name>|templates|",
    "build-env list <name>|build-env set <name> KEY=VALUE|build-env set <name> KEY --secret|",
    "build-env delete <name> KEY|",
    "create <name> --image <ref> --port <name:port[:http|tcp]>... [--env K=V]... ",
    "[--secret-file <path|->] [--instance <preset>] [--replicas <n>] ",
    "[--volume <name:mount:sizeGb[:ro]>]... [--project <slug>] [--environment <slug>] ",
    "[--restart-policy always|onFailure] [--auto-domain] [--credential <ref>]|",
    "create <name> --file <json|->|delete <name> [--purge-volumes]|restart <name>|",
    "rollback <name> --deployment <id>|deployments <name>|",
    "logs <name> [--limit <n>] [--level <lvl>] [--q <text>]|",
    "builds <name> [--limit <n>]|",
    "builds logs <name> <build-id> [--follow]|",
    "source show <name>|",
    "source connect <name> --installation <id> --repo <owner/name> --branch <b> ",
    "[--root <dir>] [--dockerfile <path>] [--target <t>] [--build-arg K=V]...|",
    "source disconnect <name> [--profile <name>]"
);

/// repeatable `--port name:containerPort[:http|tcp]`; protocol defaults to http.
fn parse_container_port(spec: &str) -> Result<serde_json::Value, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if !(2..=3).contains(&parts.len()) {
        return Err(format!(
            "--port '{spec}' must be name:containerPort[:http|tcp]"
        ));
    }
    let (name, port, protocol) = (parts[0], parts[1], parts.get(2).copied().unwrap_or("http"));
    if name.is_empty()
        || name.len() > 32
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(format!(
            "--port '{spec}' has an invalid port name (lowercase kebab-case)"
        ));
    }
    let container_port: u32 = port
        .parse()
        .map_err(|_| format!("--port '{spec}' has a non-numeric containerPort"))?;
    if !(1..=65535).contains(&container_port) {
        return Err(format!(
            "--port '{spec}' containerPort must be within 1..=65535"
        ));
    }
    if protocol != "http" && protocol != "tcp" {
        return Err(format!("--port '{spec}' protocol must be http or tcp"));
    }
    Ok(serde_json::json!({
        "name": name,
        "containerPort": container_port,
        "protocol": protocol,
    }))
}

/// repeatable `--env`/`--var` KEY=VALUE. Secret values use
/// `--secret-file` instead so they never appear in argv.
fn parse_container_env(spec: &str, flag: &str) -> Result<serde_json::Value, String> {
    let Some((name, value)) = spec.split_once('=') else {
        return Err(format!("{flag} '{spec}' must be KEY=VALUE"));
    };
    if name.is_empty() {
        return Err(format!("{flag} '{spec}' has an empty key"));
    }
    Ok(serde_json::json!({ "name": name, "value": value }))
}

const CONTAINER_SECRET_MAX_ENTRIES: usize = 256;
const CONTAINER_SECRET_VALUE_MAX_BYTES: usize = 32 * 1024;

fn parse_container_secret_entries(text: &str) -> Result<Vec<serde_json::Value>, String> {
    let entries = of_local::devvars::parse(text)
        .map_err(|e| format!("container secret file is invalid: {e}"))?;
    if entries.is_empty() {
        return Err("container secret file must contain at least one KEY=VALUE entry".into());
    }
    if entries.len() > CONTAINER_SECRET_MAX_ENTRIES {
        return Err(format!(
            "container secret file accepts at most {CONTAINER_SECRET_MAX_ENTRIES} entries"
        ));
    }
    let mut out = Vec::with_capacity(entries.len());
    for (name, value) in entries {
        if name.len() > 128 {
            return Err("container secret names must be at most 128 bytes".into());
        }
        if value.is_empty() {
            return Err(format!("container secret '{name}' has an empty value"));
        }
        if value.len() > CONTAINER_SECRET_VALUE_MAX_BYTES || value.contains('\0') {
            return Err(format!(
                "container secret '{name}' value must be at most {CONTAINER_SECRET_VALUE_MAX_BYTES} bytes without NUL"
            ));
        }
        out.push(serde_json::json!({ "name": name, "value": value }));
    }
    Ok(out)
}

fn read_container_secret_file(path: &str) -> Result<Vec<serde_json::Value>, String> {
    let text = if path == "-" {
        read_bounded_stdin_utf8(
            PLANE_JSON_BODY_MAX_BYTES,
            "container secret file from stdin",
        )?
    } else {
        read_bounded_file_utf8(
            Path::new(path),
            PLANE_JSON_BODY_MAX_BYTES,
            "container secret file",
        )?
    };
    parse_container_secret_entries(&text)
}

fn reject_container_create_argv_secret(args: &[String]) -> Result<(), String> {
    if resource_option_args(args)
        .iter()
        .any(|token| token.as_str() == "--secret" || token.starts_with("--secret="))
    {
        return Err(
            "container secret values must not be passed in argv; use --secret-file <path|->".into(),
        );
    }
    Ok(())
}

fn redact_container_create_error(error: String, secret_values: &[String]) -> String {
    let mut redacted = error;
    for value in secret_values.iter().filter(|value| !value.is_empty()) {
        redacted = redacted.replace(value, "<redacted>");
    }
    redacted
}

fn parse_container_build_arg(spec: &str) -> Result<(String, String), String> {
    let Some((name, value)) = spec.split_once('=') else {
        return Err(format!("--build-arg '{spec}' must be KEY=VALUE"));
    };
    let valid_name = !name.is_empty()
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_uppercase() || b.is_ascii_lowercase() || b == b'_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !valid_name {
        return Err(format!(
            "--build-arg '{spec}' key must match [A-Za-z_][A-Za-z0-9_]*"
        ));
    }
    if value.len() > 4096 || value.contains('\0') {
        return Err(format!(
            "--build-arg '{name}' value must be at most 4096 bytes without NUL"
        ));
    }
    Ok((name.to_string(), value.to_string()))
}

fn valid_container_git_installation(value: &str) -> bool {
    !value.is_empty() && value.len() <= 39 && value.bytes().all(|b| b.is_ascii_digit())
}

fn valid_github_repository(value: &str) -> bool {
    let Some((owner, name)) = value.split_once('/') else {
        return false;
    };
    let valid_owner = !owner.is_empty()
        && owner.len() <= 39
        && owner
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !owner.ends_with('-');
    let valid_name = !name.is_empty()
        && name.len() <= 100
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && name != "."
        && name != "..";
    valid_owner && valid_name && !name.contains('/')
}

/// Strict subset of the `git check-ref-format --branch` grammar, without
/// shelling out to Git. The leading-dash rejection stops an option-like value
/// from reaching a downstream Git command that forgot a `--` separator; the
/// rest mirrors Git's ref grammar so the CLI never forwards a name Git rejects.
fn valid_container_git_branch(value: &str) -> bool {
    if value.is_empty()
        || value.encode_utf16().count() > 255
        || value.starts_with('-')
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
        || value
            .chars()
            .any(|c| matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | ']' | '\\'))
        || value.starts_with('/')
        || value.ends_with('/')
        || value.ends_with('.')
        || value.contains("//")
        || value.contains("..")
        || value.contains("@{")
        || value == "@"
    {
        return false;
    }
    value
        .split('/')
        .all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"))
}

fn valid_container_root_directory(value: &str) -> bool {
    if value == "." {
        return true;
    }
    if value.is_empty()
        || value.encode_utf16().count() > 1024
        || value.starts_with('/')
        || value.ends_with('/')
        || value.contains('\\')
        || value.chars().any(char::is_control)
    {
        return false;
    }
    value
        .split('/')
        .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn valid_container_dockerfile_path(value: &str) -> bool {
    let windows_drive = value.len() >= 2
        && value.as_bytes()[0].is_ascii_alphabetic()
        && value.as_bytes()[1] == b':';
    !value.is_empty()
        && value.encode_utf16().count() <= 256
        && !value.contains('\0')
        && !value.starts_with('/')
        && !windows_drive
        && !value.split('/').any(|part| part == "..")
}

fn valid_container_build_target(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn container_source_connect_body(args: &[String]) -> Result<serde_json::Value, String> {
    let installation = arg(args, "--installation")
        .ok_or("containers source connect requires --installation <id>")?;
    if !valid_container_git_installation(installation) {
        return Err("--installation must be a numeric GitHub installation id".into());
    }
    let repository =
        arg(args, "--repo").ok_or("containers source connect requires --repo <owner/name>")?;
    if !valid_github_repository(repository) {
        return Err("--repo must be a GitHub repository in owner/name form".into());
    }
    let branch = arg(args, "--branch").ok_or("containers source connect requires --branch <b>")?;
    if !valid_container_git_branch(branch) {
        return Err("--branch is not a valid managed git branch name".into());
    }

    let mut body = serde_json::json!({
        "installationId": installation,
        "repository": repository,
        "branch": branch,
    });
    let object = body.as_object_mut().expect("json object literal");
    if let Some(root) = arg(args, "--root") {
        if !valid_container_root_directory(root) {
            return Err("--root must be a relative POSIX directory inside the repository".into());
        }
        object.insert("rootDirectory".into(), serde_json::json!(root));
    }
    if let Some(dockerfile) = arg(args, "--dockerfile") {
        if !valid_container_dockerfile_path(dockerfile) {
            return Err("--dockerfile must be a relative path inside the build context".into());
        }
        object.insert("dockerfilePath".into(), serde_json::json!(dockerfile));
    }
    if let Some(target) = arg(args, "--target") {
        if !valid_container_build_target(target) {
            return Err("--target must match [A-Za-z0-9_.-]{1,128}".into());
        }
        object.insert("buildTarget".into(), serde_json::json!(target));
    }

    let mut build_args = std::collections::BTreeMap::new();
    for spec in repeated_flags(args, "--build-arg") {
        let (name, value) = parse_container_build_arg(spec)?;
        if build_args.insert(name.clone(), value).is_some() {
            return Err(format!("duplicate --build-arg key '{name}'"));
        }
    }
    if build_args.len() > 32 {
        return Err("at most 32 --build-arg flags are allowed".into());
    }
    if !build_args.is_empty() {
        let encoded = serde_json::to_string(&build_args).map_err(|e| e.to_string())?;
        if encoded.len() > 65_536 {
            return Err("--build-arg values are too large in aggregate".into());
        }
        object.insert("buildArgs".into(), serde_json::json!(build_args));
    }
    Ok(body)
}

fn map_container_source_error(err: String, action: &str) -> String {
    let guidance = if err.contains("OF_GIT_INSTALLATION_NOT_OWNED") {
        Some(
            "the GitHub installation is owned by another team; choose an installation already bound to this team",
        )
    } else if err.contains("OF_GIT_REPOSITORY_NOT_OWNED") {
        Some(
            "the repository is outside the GitHub installation account; choose a repository owned by that account",
        )
    } else if err.contains("OF_IMAGE_BUILDS_DISABLED") {
        Some(
            "image builds are disabled on this control plane; enable image builds before connecting a source",
        )
    } else if err.contains("OF_BUILD_ARG_SECRET_COLLISION") {
        Some(
            "a build argument has the same name as a sealed build secret; rename the build argument or the secret",
        )
    } else {
        None
    };
    match guidance {
        Some(guidance) => format!("cannot {action} the app's GitHub source: {guidance} ({err})"),
        None => err,
    }
}

/// Build rows are deployment rows with a linked image build (image build
/// pipeline section 9.5). Image-only deployments are not builds and are
/// omitted, so `builds` never repeats the deployment history for them.
fn container_build_projection(deployment: &serde_json::Value) -> Option<serde_json::Value> {
    let build = deployment.get("build").filter(|value| !value.is_null())?;
    let build_id = build.get("buildId").and_then(serde_json::Value::as_str)?;
    let field = |object: &serde_json::Value, key: &str| {
        object.get(key).cloned().unwrap_or(serde_json::Value::Null)
    };
    Some(serde_json::json!({
        "buildId": build_id,
        "deploymentId": field(deployment, "deploymentId"),
        "status": build
            .get("status")
            .or_else(|| deployment.get("status"))
            .cloned()
            .unwrap_or(serde_json::Value::Null),
        "active": deployment
            .get("active")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        "sourceKind": field(build, "sourceKind"),
        "sourceRef": field(build, "sourceRef"),
        "sourceCommit": field(build, "sourceCommit"),
        "createdAt": deployment
            .get("createdAt")
            .or_else(|| build.get("createdAt"))
            .cloned()
            .unwrap_or(serde_json::Value::Null),
        "imageDigest": field(deployment, "imageDigest"),
        "error": field(deployment, "error"),
    }))
}

fn container_builds(
    deployments: &serde_json::Value,
    limit: Option<usize>,
) -> Vec<serde_json::Value> {
    let mut builds: Vec<serde_json::Value> = deployments
        .get("deployments")
        .and_then(serde_json::Value::as_array)
        .map(|rows| rows.iter().filter_map(container_build_projection).collect())
        .unwrap_or_default();
    if let Some(limit) = limit {
        builds.truncate(limit);
    }
    builds
}

fn container_build_deployment<'a>(
    deployments: &'a serde_json::Value,
    build_id: &str,
) -> Option<&'a serde_json::Value> {
    deployments
        .get("deployments")?
        .as_array()?
        .iter()
        .find(|deployment| {
            deployment
                .pointer("/build/buildId")
                .and_then(serde_json::Value::as_str)
                == Some(build_id)
        })
}

fn container_build_status(deployment: &serde_json::Value) -> Option<&str> {
    deployment
        .pointer("/build/status")
        .and_then(serde_json::Value::as_str)
        .or_else(|| deployment.get("status").and_then(serde_json::Value::as_str))
}

fn container_build_status_is_terminal(status: &str) -> bool {
    matches!(
        status,
        "SUCCEEDED" | "ACTIVE" | "FAILED" | "CANCELED" | "SUPERSEDED"
    )
}

fn valid_container_build_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn map_container_build_error(err: String, action: &str) -> String {
    let guidance = if err.contains("OF_IMAGE_BUILDS_DISABLED") {
        Some(
            "image builds are disabled on this control plane; enable image builds before using build history or logs",
        )
    } else if err.contains("OF_CONTAINER_NOT_FOUND") {
        Some("the container is not on this control plane; check `of containers list`")
    } else if err.contains("OF_BUILD_NOT_FOUND") {
        Some("the deployment has no linked image build; only build-backed deployments have logs")
    } else if err.contains("OF_DEPLOYMENT_NOT_FOUND") {
        Some(
            "the build deployment is no longer retained; run `of containers builds <name>` to list recent builds",
        )
    } else if err.contains("OF_BUILD_STAGE_LOG_NOT_FOUND") {
        Some("the stage log is no longer retained")
    } else {
        None
    };
    match guidance {
        Some(guidance) => format!("cannot {action}: {guidance} ({err})"),
        None => err,
    }
}

fn container_build_stage_fields(stage: &serde_json::Value) -> Result<(u32, String), String> {
    let attempt = stage
        .get("attempt")
        .and_then(serde_json::Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .filter(|value| *value > 0)
        .ok_or("plane build stage has no valid attempt number")?;
    let name = stage
        .get("stage")
        .and_then(serde_json::Value::as_str)
        .ok_or("plane build stage has no stage name")?;
    if !matches!(name, "prepare" | "build" | "push") {
        return Err(format!("plane build stage '{name}' is not supported"));
    }
    Ok((attempt, name.to_string()))
}

/// Build stdout and stderr are tenant-controlled text returned by the control
/// plane. Escape terminal control characters before writing them for an
/// operator, while preserving newline and tab as ordinary log layout. The
/// escaped form keeps the evidence visible without letting ESC, C0, or C1
/// characters drive the terminal.
fn escape_build_log_control_chars(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\n' | '\t' => out.push(ch),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn container_build_stage_sort_key(stage: &serde_json::Value) -> (u64, String, u8) {
    let attempt = stage
        .get("attempt")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let created = stage
        .get("createdAt")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    let order = match stage.get("stage").and_then(serde_json::Value::as_str) {
        Some("prepare") => 0,
        Some("build") => 1,
        Some("push") => 2,
        _ => 3,
    };
    (attempt, created, order)
}

fn print_container_build_stage(stage: &serde_json::Value) -> Result<(), String> {
    let (attempt, name) = container_build_stage_fields(stage)?;
    let truncated = stage
        .get("truncated")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let stdout = stage
        .get("stdout")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let stderr = stage
        .get("stderr")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let mut out = std::io::stdout().lock();
    write!(out, "==> attempt {attempt} {name}").map_err(|e| format!("write build log: {e}"))?;
    if truncated {
        write!(out, " (truncated)").map_err(|e| format!("write build log: {e}"))?;
    }
    writeln!(out).map_err(|e| format!("write build log: {e}"))?;
    for raw in [stdout, stderr] {
        if raw.is_empty() {
            continue;
        }
        let text = escape_build_log_control_chars(raw);
        out.write_all(text.as_bytes())
            .map_err(|e| format!("write build log: {e}"))?;
        if !text.ends_with('\n') {
            writeln!(out).map_err(|e| format!("write build log: {e}"))?;
        }
    }
    out.flush().map_err(|e| format!("write build log: {e}"))
}

async fn print_new_container_build_stages(
    client: &of_local::plane::PlaneClient,
    logs_path: &str,
    printed: &mut Vec<(u32, String)>,
) -> Result<(), String> {
    let summaries = client
        .get(logs_path)
        .await
        .map_err(|e| map_container_build_error(e, "read the image build log"))?;
    let rows = summaries
        .get("logs")
        .and_then(serde_json::Value::as_array)
        .ok_or("plane build log response has no logs array")?;
    let mut stages: Vec<&serde_json::Value> = rows.iter().collect();
    stages.sort_by_key(|stage| container_build_stage_sort_key(stage));
    for summary in stages {
        let (attempt, name) = container_build_stage_fields(summary)?;
        let key = (attempt, name.clone());
        if printed.contains(&key) {
            continue;
        }
        let path = format!("{logs_path}/{attempt}/{name}");
        match client.get(&path).await {
            Ok(value) => {
                let stage = value
                    .get("log")
                    .ok_or("plane build stage response has no log object")?;
                print_container_build_stage(stage)?;
                printed.push(key);
            }
            // A summary can land before its capture. Follow mode retries on
            // the next poll; a single read simply omits the missing stage.
            Err(err) if err.contains("OF_BUILD_STAGE_LOG_NOT_FOUND") => continue,
            Err(err) => return Err(map_container_build_error(err, "read the image build log")),
        }
    }
    Ok(())
}

async fn print_container_build_logs(
    client: &of_local::plane::PlaneClient,
    base: &str,
    name: &str,
    build_id: &str,
    follow: bool,
) -> Result<(), String> {
    let deployments_path = format!("{base}/{name}/deployments");
    let mut printed = Vec::new();
    loop {
        let deployments = client
            .get(&deployments_path)
            .await
            .map_err(|e| map_container_build_error(e, "read the image build log"))?;
        let deployment = container_build_deployment(&deployments, build_id).ok_or_else(|| {
            format!(
                "image build '{build_id}' was not found under container '{name}'; run `of containers builds {name}` to list recent builds"
            )
        })?;
        let status = container_build_status(deployment).ok_or(
            "plane build deployment has no status; image build history may be unavailable",
        )?;
        let terminal = container_build_status_is_terminal(status);
        let deployment_id = deployment
            .get("deploymentId")
            .and_then(serde_json::Value::as_str)
            .ok_or("plane build deployment has no deploymentId")?;
        let logs_path = format!(
            "{base}/{name}/deployments/{}/logs",
            urlencoding_encode(deployment_id)
        );
        print_new_container_build_stages(client, &logs_path, &mut printed).await?;
        if !follow || terminal {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    Ok(())
}

/// repeatable `--volume name:mountPath:sizeGb[:ro]`.
fn parse_container_volume(spec: &str) -> Result<serde_json::Value, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if !(3..=4).contains(&parts.len()) {
        return Err(format!(
            "--volume '{spec}' must be name:mountPath:sizeGb[:ro]"
        ));
    }
    let read_only = match parts.get(3).copied() {
        None => false,
        Some("ro") => true,
        Some(other) => {
            return Err(format!(
                "--volume '{spec}' has unknown modifier '{other}' (use 'ro')"
            ))
        }
    };
    let size_gb: u32 = parts[2]
        .parse()
        .map_err(|_| format!("--volume '{spec}' has a non-numeric sizeGb"))?;
    Ok(serde_json::json!({
        "name": parts[0],
        "mountPath": parts[1],
        "sizeGb": size_gb,
        "readOnly": read_only,
    }))
}

fn repeated_flags<'a>(args: &'a [String], name: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut iter = args.iter().enumerate();
    while let Some((index, token)) = iter.next() {
        if token == "--" {
            break;
        }
        if token == name {
            if let Some(value) = args.get(index + 1) {
                out.push(value.as_str());
                iter.next();
            }
        } else if let Some(inline) = token.strip_prefix(name).and_then(|t| t.strip_prefix('=')) {
            out.push(inline);
        }
    }
    out
}

fn read_json_file_or_stdin(path: &str, label: &str) -> Result<serde_json::Value, String> {
    let raw = if path == "-" {
        let mut buf = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)
            .map_err(|e| format!("read {label} from stdin: {e}"))?;
        buf
    } else {
        std::fs::read_to_string(path).map_err(|e| format!("read {label} '{path}': {e}"))?
    };
    if raw.len() > 1024 * 1024 {
        return Err(format!("{label} must be at most 1 MiB of JSON"));
    }
    serde_json::from_str(&raw).map_err(|e| format!("{label} is not valid JSON: {e}"))
}

fn valid_container_build_env_name(name: &str) -> Result<(), String> {
    let valid = !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !valid {
        return Err("build variable names must match [A-Za-z_][A-Za-z0-9_]{0,127}".into());
    }
    let reserved = matches!(
        name,
        "CI" | "HOME" | "PATH" | "IFS" | "ENV" | "BASH_ENV" | "SHELLOPTS" | "BASHOPTS" | "PS4"
    ) || name.starts_with("OPENFLARE_")
        || name.starts_with("PLANE_")
        || name.starts_with("GIT_RUNNER_")
        || name.starts_with("DOCKER_");
    if reserved {
        return Err("reserved build variable name".into());
    }
    Ok(())
}

fn valid_container_build_env_value(value: &str) -> Result<(), String> {
    if utf16_units(value) > 8192 {
        return Err("build variable values must be at most 8192 UTF-16 code units".into());
    }
    if value.contains('\0') {
        return Err("build variable values must not contain NUL".into());
    }
    Ok(())
}

fn parse_container_build_env_spec(
    spec: &str,
    secret: bool,
) -> Result<(String, Option<String>), String> {
    if secret {
        if spec.contains('=') {
            return Err(
                "build secret values must not be passed in argv; use KEY --secret and provide the value on stdin"
                    .into(),
            );
        }
        valid_container_build_env_name(spec)?;
        return Ok((spec.to_string(), None));
    }
    let Some((name, value)) = spec.split_once('=') else {
        return Err("containers build-env set requires KEY=VALUE (or KEY --secret)".into());
    };
    valid_container_build_env_name(name)?;
    valid_container_build_env_value(value)?;
    Ok((name.to_string(), Some(value.to_string())))
}

fn read_container_build_env_secret(key: &str) -> Result<String, String> {
    let mut value = if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        prompt_hidden_line(&format!("Build secret value for {key} (input hidden): "))?
    } else {
        let mut value = String::new();
        std::io::stdin()
            .read_to_string(&mut value)
            .map_err(|e| format!("read build secret value from stdin: {e}"))?;
        value
    };
    while value.ends_with('\n') || value.ends_with('\r') {
        value.pop();
    }
    if value.is_empty() {
        return Err("build secret value is empty".into());
    }
    valid_container_build_env_value(&value)?;
    Ok(value)
}

fn redact_container_build_env_error(error: String, secret: Option<&str>) -> String {
    match secret.filter(|value| !value.is_empty()) {
        Some(value) => error.replace(value, "<redacted>"),
        None => error,
    }
}

fn container_build_env_updated_variables(
    current: &serde_json::Value,
    key: &str,
    secret: bool,
    value: &str,
) -> Result<Vec<serde_json::Value>, String> {
    let rows = current
        .get("variables")
        .and_then(|v| v.as_array())
        .ok_or("plane build-environment response has no variables array")?;
    let replacement = if secret {
        serde_json::json!({"name": key, "secret": true, "value": value})
    } else {
        serde_json::json!({"name": key, "secret": false, "value": value})
    };
    let mut out = Vec::new();
    let mut replaced = false;
    for row in rows {
        let object = row
            .as_object()
            .ok_or("plane build-environment response has a malformed variable entry")?;
        let name = object
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or("plane build-environment response has a variable without a name")?;
        let row_secret = object
            .get("secret")
            .and_then(|v| v.as_bool())
            .ok_or("plane build-environment response has a variable without a secret flag")?;
        if name == key {
            out.push(replacement.clone());
            replaced = true;
        } else if row_secret {
            out.push(serde_json::json!({"name": name, "secret": true}));
        } else {
            let existing = object
                .get("value")
                .and_then(|v| v.as_str())
                .ok_or("plane build-environment response has a public variable without a value")?;
            out.push(serde_json::json!({
                "name": name,
                "secret": false,
                "value": existing,
            }));
        }
    }
    if !replaced {
        out.push(replacement);
    }
    if out.len() > 64 {
        return Err("build environment accepts at most 64 variables".into());
    }
    out.sort_by(|a, b| {
        a.get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .cmp(b.get("name").and_then(|v| v.as_str()).unwrap_or(""))
    });
    Ok(out)
}

fn redact_container_build_env_response(value: &serde_json::Value) -> serde_json::Value {
    let mut redacted = value.clone();
    if let Some(rows) = redacted.get_mut("variables").and_then(|v| v.as_array_mut()) {
        for row in rows {
            if row.get("secret").and_then(|v| v.as_bool()) == Some(true) {
                if let Some(object) = row.as_object_mut() {
                    object.remove("value");
                }
            }
        }
    }
    redacted
}

fn container_build_env_revision(current: &serde_json::Value) -> Result<&str, String> {
    let revision = current
        .get("revision")
        .and_then(|v| v.as_str())
        .ok_or("plane build-environment response has no revision")?;
    if revision.is_empty() {
        return Err("plane build-environment response has an empty revision".into());
    }
    Ok(revision)
}

fn container_build_env_step_up_error(value: &serde_json::Value) -> Option<String> {
    let error = value.get("error")?;
    if error.get("code").and_then(|v| v.as_str()) != Some("OF_STEP_UP_REQUIRED") {
        return None;
    }
    let message = error
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or("Confirm it is you to continue.")
        .trim_end_matches('.');
    Some(format!(
        "{message}. of cannot perform a console second-factor step-up; use a scoped API key for CLI access, or confirm this action in the console."
    ))
}

fn plane_response_data(value: &serde_json::Value) -> serde_json::Value {
    value.get("data").cloned().unwrap_or_else(|| value.clone())
}

async fn container_build_env_write(
    client: &of_local::plane::PlaneClient,
    method: reqwest::Method,
    path: &str,
    body: Option<serde_json::Value>,
    revision: &str,
    build_secret: Option<&str>,
) -> Result<serde_json::Value, String> {
    let mut if_match = String::with_capacity(revision.len() + 2);
    if_match.push('"');
    if_match.push_str(revision);
    if_match.push('"');
    let headers = [("if-match", if_match.as_str())];
    let (status, json, raw) = client
        .request_raw(method, path, body, &headers)
        .await
        .map_err(|e| redact_container_build_env_error(e, build_secret))?;

    if status == 403 {
        if let Some(error) = container_build_env_step_up_error(&json) {
            return Err(redact_container_build_env_error(error, build_secret));
        }
    }

    if (200..300).contains(&status) {
        return Ok(plane_response_data(&json));
    }
    let error = of_local::plane::plane_error_str(status, &json, &raw);
    let error = if status == 412 {
        format!(
            "{error}; the build environment changed concurrently, so no change was made; list it again and retry the command"
        )
    } else {
        error
    };
    Err(redact_container_build_env_error(error, build_secret))
}

async fn cmd_containers_build_env(args: &[String]) -> Result<(), String> {
    let pos = positional_with_bare(args, &["--secret"]);
    let action = pos.get(1).map(String::as_str).unwrap_or("");
    let arity_ok = match action {
        "list" | "ls" => pos.len() == 3,
        "set" | "delete" | "rm" => pos.len() == 4,
        _ => false,
    };
    if !arity_ok {
        return Err("usage: of containers build-env list <name>|set <name> KEY=VALUE|set <name> KEY --secret|delete <name> KEY [--profile <name>]".into());
    }
    let bare: &[&str] = match action {
        "set" => &["--secret"],
        "list" | "ls" => &["--json"],
        _ => &[],
    };
    validate_resource_option_syntax_repeatable(
        resource_option_args(args),
        &["--profile"],
        bare,
        "of containers build-env",
        &[],
    )?;
    let (client, cell, team) = plane_context(args).await?;
    let name = pos.get(2).expect("arity checked");
    let name_segment = of_local::plane::id_segment(name)?;
    let path =
        format!("/api/v1/cells/{cell}/teams/{team}/containers/{name_segment}/build-environment");
    match action {
        "list" | "ls" => {
            let current = client.get(&path).await?;
            print_json(&redact_container_build_env_response(&current));
        }
        "set" => {
            let secret = args.iter().any(|a| a == "--secret");
            let spec = pos.get(3).expect("arity checked");
            let (key, inline_value) = parse_container_build_env_spec(spec, secret)?;
            let value = if secret {
                read_container_build_env_secret(&key)?
            } else {
                inline_value.expect("non-secret parse carries a value")
            };
            let current = client.get(&path).await?;
            let revision = container_build_env_revision(&current)?.to_string();
            let variables = container_build_env_updated_variables(&current, &key, secret, &value)?;
            let secret_value = secret.then_some(value.as_str());
            let out = container_build_env_write(
                &client,
                reqwest::Method::PUT,
                &path,
                Some(serde_json::json!({"variables": variables})),
                &revision,
                secret_value,
            )
            .await?;
            print_json(&redact_container_build_env_response(&out));
        }
        "delete" | "rm" => {
            let key = pos.get(3).expect("arity checked");
            valid_container_build_env_name(key)?;
            let current = client.get(&path).await?;
            let revision = container_build_env_revision(&current)?.to_string();
            let key_segment = of_local::plane::id_segment(key)?;
            let out = container_build_env_write(
                &client,
                reqwest::Method::DELETE,
                &format!("{path}/{key_segment}"),
                None,
                &revision,
                None,
            )
            .await?;
            print_json(&redact_container_build_env_response(&out));
        }
        _ => unreachable!("build-env arity validation rejects unknown actions"),
    }
    Ok(())
}

async fn cmd_containers(args: &[String]) -> Result<(), String> {
    let pos = positional(args);
    let action = pos.first().map(String::as_str).unwrap_or("");
    if action == "build-env" {
        return cmd_containers_build_env(args).await;
    }
    // Refuse secret values in argv before any other parsing, including the
    // arity check, so every `create` invocation gets the same actionable
    // error and no request can be attempted with a value typed on the
    // command line.
    if action == "create" {
        reject_container_create_argv_secret(args)?;
    }
    let arity_ok = match action {
        "list" | "ls" | "templates" => pos.len() == 1,
        "info" | "delete" | "rm" | "restart" | "deployments" | "logs" => pos.len() == 2,
        "rollback" => pos.len() == 2,
        "create" => pos.len() == 2,
        "builds" => {
            (pos.len() == 2) || (pos.get(1).map(String::as_str) == Some("logs") && pos.len() == 4)
        }
        "source" => {
            matches!(
                pos.get(1).map(String::as_str),
                Some("show" | "connect" | "disconnect")
            ) && pos.len() == 3
        }
        _ => false,
    };
    if !arity_ok {
        return Err(CONTAINERS_USAGE.into());
    }
    // Strict option syntax per action; everything else fails closed.
    let (value_options, bare_options): (&[&str], &[&str]) = match action {
        "create" => (
            &[
                "--profile",
                "--file",
                "--image",
                "--port",
                "--env",
                "--var",
                "--secret-file",
                "--instance",
                "--replicas",
                "--volume",
                "--project",
                "--environment",
                "--restart-policy",
                "--credential",
            ],
            &["--auto-domain"],
        ),
        "delete" | "rm" => (&["--profile"], &["--purge-volumes"]),
        "rollback" => (&["--profile", "--deployment"], &[]),
        "logs" => (&["--profile", "--limit", "--level", "--q"], &["--json"]),
        "builds" if pos.get(1).map(String::as_str) == Some("logs") => {
            (&["--profile"], &["--follow"])
        }
        "builds" => (&["--profile", "--limit"], &["--json"]),
        "source" if pos.get(1).map(String::as_str) == Some("connect") => (
            &[
                "--profile",
                "--installation",
                "--repo",
                "--branch",
                "--root",
                "--dockerfile",
                "--target",
                "--build-arg",
            ],
            &[],
        ),
        "source" if pos.get(1).map(String::as_str) == Some("show") => (&["--profile"], &["--json"]),
        "source" if pos.get(1).map(String::as_str) == Some("disconnect") => (&["--profile"], &[]),
        _ => (&["--profile"], &["--json"]),
    };
    validate_resource_option_syntax_repeatable(
        resource_option_args(args),
        value_options,
        bare_options,
        "of containers",
        &["--port", "--env", "--var", "--volume", "--build-arg"],
    )?;
    let (client, cell, team) = plane_context(args).await?;
    let base = format!("/api/v1/cells/{cell}/teams/{team}/containers");
    match action {
        "list" | "ls" => print_json(&client.get(&base).await?),
        "templates" => print_json(
            &client
                .get(&format!(
                    "/api/v1/cells/{cell}/teams/{team}/container-templates"
                ))
                .await?,
        ),
        "info" => {
            let name = of_local::plane::id_segment(pos.get(1).expect("arity checked"))?;
            print_json(&client.get(&format!("{base}/{name}")).await?)
        }
        "deployments" => {
            let name = of_local::plane::id_segment(pos.get(1).expect("arity checked"))?;
            print_json(&client.get(&format!("{base}/{name}/deployments")).await?)
        }
        "builds" => {
            if pos.get(1).map(String::as_str) == Some("logs") {
                let name = of_local::plane::id_segment(pos.get(2).expect("arity checked"))?;
                let build_id = pos.get(3).expect("arity checked");
                if !valid_container_build_id(build_id) {
                    return Err(
                        "containers builds logs requires a build id of 1-64 letters, digits, '_' or '-'"
                            .into(),
                    );
                }
                let follow = args.iter().any(|a| a == "--follow");
                print_container_build_logs(&client, &base, &name, build_id, follow).await?;
                return Ok(());
            }
            let name = of_local::plane::id_segment(pos.get(1).expect("arity checked"))?;
            let limit = num_flag::<u32>(args, "--limit")?;
            if let Some(limit) = limit {
                if !(1..=100).contains(&limit) {
                    return Err("--limit must be within 1..=100 for container builds".into());
                }
            }
            let deployments = client
                .get(&format!("{base}/{name}/deployments"))
                .await
                .map_err(|e| map_container_build_error(e, "list image builds for the app"))?;
            let builds = container_builds(&deployments, limit.map(|value| value as usize));
            print_json(&serde_json::json!({ "builds": builds }));
        }
        "logs" => {
            let name = of_local::plane::id_segment(pos.get(1).expect("arity checked"))?;
            let mut query = Vec::new();
            if let Some(limit) = num_flag::<u32>(args, "--limit")? {
                query.push(format!("limit={limit}"));
            }
            if let Some(level) = arg(args, "--level") {
                query.push(format!("level={}", urlencoding_encode(level)));
            }
            if let Some(q) = arg(args, "--q") {
                query.push(format!("q={}", urlencoding_encode(q)));
            }
            let suffix = if query.is_empty() {
                String::new()
            } else {
                format!("?{}", query.join("&"))
            };
            print_json(&client.get(&format!("{base}/{name}/logs{suffix}")).await?)
        }
        "create" => {
            let name = pos.get(1).expect("arity checked");
            let body = if let Some(file) = arg(args, "--file") {
                let rejected: Vec<&str> = [
                    "--image",
                    "--port",
                    "--env",
                    "--var",
                    "--secret-file",
                    "--instance",
                    "--replicas",
                    "--volume",
                    "--project",
                    "--environment",
                    "--restart-policy",
                    "--credential",
                ]
                .into_iter()
                .filter(|flag| arg(args, flag).is_some() || !repeated_flags(args, flag).is_empty())
                .collect();
                if !rejected.is_empty() {
                    return Err(format!(
                        "--file cannot be combined with {}",
                        rejected.join(", ")
                    ));
                }
                if args.iter().any(|a| a == "--auto-domain") {
                    return Err("--file cannot be combined with --auto-domain".into());
                }
                let mut body = read_json_file_or_stdin(file, "container create file")?;
                let object = body
                    .as_object_mut()
                    .ok_or("container create file must be a JSON object")?;
                match object.get("name").and_then(|v| v.as_str()) {
                    Some(existing) if existing != name => {
                        return Err(format!(
                            "container create file name '{existing}' does not match '{name}'"
                        ));
                    }
                    Some(_) => {}
                    None => {
                        object.insert("name".into(), serde_json::Value::String(name.to_string()));
                    }
                }
                body
            } else {
                let image = arg(args, "--image")
                    .ok_or("containers create requires --image <ref> (or --file <json|->)")?;
                let ports: Vec<serde_json::Value> = repeated_flags(args, "--port")
                    .into_iter()
                    .map(parse_container_port)
                    .collect::<Result<_, _>>()?;
                if ports.is_empty() {
                    return Err(
                        "containers create requires at least one --port <name:containerPort[:http|tcp]>"
                            .into(),
                    );
                }
                let env: Vec<serde_json::Value> = repeated_flags(args, "--env")
                    .into_iter()
                    .chain(repeated_flags(args, "--var"))
                    .map(|spec| parse_container_env(spec, "--env"))
                    .collect::<Result<_, _>>()?;
                let secrets = match arg(args, "--secret-file") {
                    Some(path) => read_container_secret_file(path)?,
                    None => Vec::new(),
                };
                let volumes: Vec<serde_json::Value> = repeated_flags(args, "--volume")
                    .into_iter()
                    .map(parse_container_volume)
                    .collect::<Result<_, _>>()?;
                let restart_policy = match arg(args, "--restart-policy") {
                    None => None,
                    Some(policy @ ("always" | "onFailure")) => Some(policy),
                    Some(_) => {
                        return Err("--restart-policy must be always or onFailure".into());
                    }
                };
                let mut body = serde_json::json!({
                    "name": name,
                    "image": image,
                    "ports": ports,
                });
                let object = body.as_object_mut().expect("json object literal");
                if !env.is_empty() {
                    object.insert("env".into(), serde_json::Value::Array(env));
                }
                if !secrets.is_empty() {
                    object.insert("secrets".into(), serde_json::Value::Array(secrets));
                }
                if !volumes.is_empty() {
                    object.insert("volumes".into(), serde_json::Value::Array(volumes));
                }
                // The plane requires `instance`; default to the `basic` preset.
                let instance = arg(args, "--instance").unwrap_or("basic");
                object.insert("instance".into(), serde_json::json!(instance));
                if let Some(replicas) = num_flag::<u32>(args, "--replicas")? {
                    object.insert("replicas".into(), serde_json::json!(replicas));
                }
                if let Some(project) = arg(args, "--project") {
                    object.insert("project".into(), serde_json::json!(project));
                }
                if let Some(environment) = arg(args, "--environment") {
                    object.insert("environment".into(), serde_json::json!(environment));
                }
                if let Some(policy) = restart_policy {
                    object.insert("restartPolicy".into(), serde_json::json!(policy));
                }
                if args.iter().any(|a| a == "--auto-domain") {
                    object.insert("autoDomain".into(), serde_json::json!(true));
                }
                if let Some(credential) = arg(args, "--credential") {
                    object.insert("imageCredentialRef".into(), serde_json::json!(credential));
                }
                body
            };
            let secret_values: Vec<String> = body
                .get("secrets")
                .and_then(|entries| entries.as_array())
                .map(|entries| {
                    entries
                        .iter()
                        .filter_map(|entry| entry.get("value").and_then(|value| value.as_str()))
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            print_json(
                &client
                    .post(&base, body)
                    .await
                    .map_err(|e| redact_container_create_error(e, &secret_values))?,
            )
        }
        "source" => {
            let subaction = pos.get(1).expect("arity checked").as_str();
            let name = of_local::plane::id_segment(pos.get(2).expect("arity checked"))?;
            let binding = format!("{base}/{name}/git-deploy/binding");
            match subaction {
                "show" => print_json(
                    &client
                        .get(&binding)
                        .await
                        .map_err(|e| map_container_source_error(e, "show"))?,
                ),
                "connect" => {
                    let body = container_source_connect_body(args)?;
                    print_json(
                        &client
                            .put(&binding, body)
                            .await
                            .map_err(|e| map_container_source_error(e, "connect"))?,
                    )
                }
                "disconnect" => print_json(
                    &client
                        .delete(&binding)
                        .await
                        .map_err(|e| map_container_source_error(e, "disconnect"))?,
                ),
                _ => unreachable!("containers source arity validation rejects unknown actions"),
            }
        }
        "delete" | "rm" => {
            let name = of_local::plane::id_segment(pos.get(1).expect("arity checked"))?;
            let suffix = if args.iter().any(|a| a == "--purge-volumes") {
                "?purgeVolumes=1"
            } else {
                ""
            };
            print_json(&client.delete(&format!("{base}/{name}{suffix}")).await?)
        }
        "restart" => {
            let name = of_local::plane::id_segment(pos.get(1).expect("arity checked"))?;
            print_json(
                &client
                    .post(&format!("{base}/{name}/restart"), serde_json::json!({}))
                    .await?,
            )
        }
        "rollback" => {
            let name = of_local::plane::id_segment(pos.get(1).expect("arity checked"))?;
            let deployment = arg(args, "--deployment")
                .ok_or("containers rollback requires --deployment <id>")?;
            print_json(
                &client
                    .post(
                        &format!("{base}/{name}/rollback"),
                        serde_json::json!({ "deploymentId": deployment }),
                    )
                    .await?,
            )
        }
        _ => unreachable!("containers arity validation rejects unknown actions"),
    }
    Ok(())
}

fn urlencoding_encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

// The dispatch decision that routes a d1 action into the data-plane path.
// Kept as a pure function so the regression test can prove export/import
// stay reachable -- when they were missing here the commands silently fell
// through to the management usage error even though cmd_d1_data implemented
// them.
fn d1_data_plane_action(action: &str) -> bool {
    matches!(
        action,
        "query"
            | "execute"
            | "migrations"
            | "promote"
            | "promotions"
            | "stats"
            | "info"
            | "time-travel"
            | "export"
            | "import"
    )
}

async fn cmd_d1(args: &[String]) -> Result<(), String> {
    validate_d1_option_syntax(args)?;
    let pos = positional(args);
    let action = pos.first().map(String::as_str).unwrap_or("");
    if d1_data_plane_action(action) {
        return cmd_d1_data(args, &pos).await;
    }
    let management_usage =
        "usage: of d1 list|create <name>|delete <name|database-id> [--wait-ms <n>]";
    let arity_ok = match action {
        "list" | "ls" => pos.len() == 1,
        "create" | "delete" | "rm" => pos.len() == 2,
        _ => false,
    };
    if !arity_ok {
        return Err(management_usage.into());
    }
    let management_allowed: &[&str] = match action {
        "list" | "ls" | "create" => &[],
        "delete" | "rm" => &["--wait-ms"],
        _ => return Err(management_usage.into()),
    };
    validate_resource_action_options(args, management_allowed, management_usage)?;
    let options = d1_option_args(args);
    let (client, cell, team) = plane_context(options).await?;
    let base = format!("/api/v1/cells/{cell}/d1/databases");
    match action {
        "list" | "ls" => {
            print_json(&resource_list(&client, &format!("{base}?teamId={team}")).await?)
        }
        "create" => {
            let name = pos.get(1).expect("arity checked");
            of_local::plane::valid_plane_id("d1 database name", name)?;
            print_json(
                &client
                    .post(&base, serde_json::json!({"teamId": team, "name": name}))
                    .await?,
            );
        }
        "delete" | "rm" => {
            let wanted = pos.get(1).expect("arity checked");
            let list = resource_list(&client, &format!("{base}?teamId={team}")).await?;
            let id = of_local::plane::resolve_named_resource(
                &list,
                "databases",
                "database_id",
                "name",
                wanted,
            )?;
            let segment = of_local::plane::id_segment(&id)?;
            let submitted = client.delete(&format!("{base}/{segment}")).await?;
            if let Some(op_id) = submitted.get("opId").and_then(|v| v.as_str()) {
                let wait_ms = cell_op_wait_ms(options)?;
                print_json(&wait_plane_op(&client, &cell, op_id, wait_ms, "d1", "DROP").await?);
            } else {
                print_json(&submitted);
            }
        }
        _ => return Err(management_usage.into()),
    }
    Ok(())
}

async fn queue_resource_id(
    client: &of_local::plane::PlaneClient,
    base: &str,
    team: &str,
    wanted: &str,
) -> Result<String, String> {
    let list = resource_list(client, &format!("{base}?teamId={team}")).await?;
    of_local::plane::resolve_named_resource(&list, "queues", "queue_id", "name", wanted)
}

const QUEUE_VALUE_OPTIONS: &[&str] = &[
    "--profile",
    "--wait-ms",
    "--delivery-delay-seconds",
    "--delivery-delay-secs",
    "--file",
    "--content-type",
    "--delay-secs",
    "--max-retries",
    "--message-retries",
    "--dead-letter-queue",
    "--batch-size",
    "--visibility-timeout-ms",
];
const QUEUE_BARE_OPTIONS: &[&str] = &["--json", "--yes"];
const QUEUE_MESSAGE_MAX_BYTES: usize = 128_000;
const QUEUE_MAX_DELAY_SECS: u32 = 86_400;
const QUEUE_MAX_BATCH_SIZE: u32 = 100;
const QUEUE_MAX_VISIBILITY_TIMEOUT_MS: u64 = 43_200_000;
const QUEUE_MAX_RETRIES: u32 = 100;

fn queue_option_args(args: &[String]) -> &[String] {
    resource_option_args(args)
}

fn validate_queue_option_syntax(args: &[String]) -> Result<(), String> {
    validate_resource_option_syntax(args, QUEUE_VALUE_OPTIONS, QUEUE_BARE_OPTIONS, "queues")
}

fn validate_queue_action_arity(pos: &[String], action: &str) -> Result<(), String> {
    let ok = match action {
        "list" | "ls" => pos.len() == 1,
        "create" | "delete" | "rm" | "update" | "stats" | "pull" | "ack" => pos.len() == 2,
        "send" => (2..=3).contains(&pos.len()),
        "consumer" => {
            pos.len() == 4
                && pos.get(1).is_some_and(|v| v == "http")
                && pos.get(2).is_some_and(|v| v == "add" || v == "remove")
        }
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err("usage: of queues list|create <name>|delete <name|queue-id>|update <name|queue-id>|send <name|queue-id> [body]|stats <name|queue-id>|consumer http add|remove <name|queue-id>|pull <name|queue-id>|ack <name|queue-id> [args]".into())
    }
}

fn validate_queue_action_options(
    args: &[String],
    pos: &[String],
    action: &str,
) -> Result<(), String> {
    let usage = "usage: of queues list|create|delete|update|send|stats|consumer http add|remove|pull|ack [args]";
    let allowed: &[&str] = match action {
        "list" | "ls" | "stats" => &[],
        "create" | "update" => &["--delivery-delay-seconds", "--delivery-delay-secs"],
        "delete" | "rm" => &["--wait-ms"],
        "send" => &["--file", "--content-type", "--delay-secs", "--wait-ms"],
        "pull" => &["--batch-size", "--visibility-timeout-ms", "--wait-ms"],
        "ack" => &["--file", "--wait-ms"],
        "consumer" => match pos.get(2).map(String::as_str) {
            Some("add") => &[
                "--max-retries",
                "--message-retries",
                "--dead-letter-queue",
                "--wait-ms",
            ],
            Some("remove") => &["--wait-ms"],
            _ => return Err(usage.into()),
        },
        _ => return Err(usage.into()),
    };
    validate_resource_action_options(args, allowed, usage)
}

fn queue_delivery_delay(args: &[String]) -> Result<Option<u32>, String> {
    let plane = num_flag::<u32>(args, "--delivery-delay-seconds")?;
    let wrangler = num_flag::<u32>(args, "--delivery-delay-secs")?;
    if plane.is_some() && wrangler.is_some() {
        return Err(
            "use either --delivery-delay-seconds or --delivery-delay-secs, not both".into(),
        );
    }
    let delay = plane.or(wrangler);
    if delay.is_some_and(|value| value > QUEUE_MAX_DELAY_SECS) {
        return Err("delivery delay must be 0-86400 seconds".into());
    }
    Ok(delay)
}

fn queue_send_body(args: &[String], pos: &[String]) -> Result<String, String> {
    let inline = pos.get(2);
    let file = arg(args, "--file");
    let body = match (inline, file) {
        (Some(_), Some(_)) => return Err("use either an inline body or --file, not both".into()),
        (Some(body), None) => body.clone(),
        (None, Some("-")) | (None, None) => {
            read_bounded_stdin_utf8(QUEUE_MESSAGE_MAX_BYTES, "queue message from stdin")?
        }
        (None, Some(path)) => read_bounded_file_utf8(
            Path::new(path),
            QUEUE_MESSAGE_MAX_BYTES,
            "queue message file",
        )?,
    };
    // The plane schema's larger JSON-string limit is not the end-to-end
    // constraint: of-sql enforces the Cloudflare decimal 128000-byte single
    // message cap after UTF-8 encoding. Bytes are therefore the honest CLI
    // boundary; UTF-16 code units can never exceed UTF-8 bytes for a string.
    if body.is_empty() || body.len() > QUEUE_MESSAGE_MAX_BYTES {
        return Err("queue message body must be UTF-8 text of 1-128000 bytes".into());
    }
    Ok(body)
}

fn queue_send_parts(args: &[String], pos: &[String]) -> Result<(String, String, u32), String> {
    let body = queue_send_body(args, pos)?;
    let content_type = arg(args, "--content-type").unwrap_or("text");
    if !matches!(content_type, "text" | "json" | "bytes") {
        return Err("--content-type must be text, json, or bytes".into());
    }
    if content_type == "json" {
        serde_json::from_str::<serde_json::Value>(&body)
            .map_err(|e| format!("queue message body is not valid JSON: {e}"))?;
    }
    let delay = num_flag::<u32>(args, "--delay-secs")?.unwrap_or(0);
    if delay > QUEUE_MAX_DELAY_SECS {
        return Err("--delay-secs must be 0-86400".into());
    }
    Ok((body, content_type.to_string(), delay))
}

fn validate_queue_receipt(
    entry: &serde_json::Value,
    kind: &str,
    index: usize,
) -> Result<(), String> {
    let object = entry
        .as_object()
        .ok_or_else(|| format!("queues ack {kind}[{index}] must be an object"))?;
    for key in object.keys() {
        let valid = key == "lease_id" || (kind == "retries" && key == "delay_seconds");
        if !valid {
            return Err(format!(
                "queues ack {kind}[{index}] has unknown field '{key}'"
            ));
        }
    }
    let lease = object
        .get("lease_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("queues ack {kind}[{index}].lease_id must be a string"))?;
    if lease.is_empty() || utf16_units(lease) > 512 {
        return Err(format!(
            "queues ack {kind}[{index}].lease_id must be 1-512 UTF-16 code units"
        ));
    }
    if kind == "retries" {
        if let Some(delay) = object.get("delay_seconds") {
            let valid = delay
                .as_u64()
                .is_some_and(|value| value <= QUEUE_MAX_DELAY_SECS as u64);
            if !valid {
                return Err(format!(
                    "queues ack retries[{index}].delay_seconds must be an integer 0-86400"
                ));
            }
        }
    }
    Ok(())
}

fn normalize_queue_ack_payload(value: serde_json::Value) -> Result<serde_json::Value, String> {
    let object = value
        .as_object()
        .ok_or("queues acknowledgements must be a JSON object")?;
    for key in object.keys() {
        if key != "acks" && key != "retries" {
            return Err(format!(
                "queues acknowledgements have unknown field '{key}'"
            ));
        }
    }
    let normalized = serde_json::json!({
        "acks": object.get("acks").cloned().unwrap_or_else(|| serde_json::json!([])),
        "retries": object.get("retries").cloned().unwrap_or_else(|| serde_json::json!([])),
    });
    for kind in ["acks", "retries"] {
        let entries = normalized
            .get(kind)
            .and_then(|v| v.as_array())
            .ok_or_else(|| format!("queues acknowledgements.{kind} must be an array"))?;
        if entries.len() > 100 {
            return Err(format!(
                "queues acknowledgements.{kind} accepts at most 100 receipts"
            ));
        }
        for (index, entry) in entries.iter().enumerate() {
            validate_queue_receipt(entry, kind, index)?;
        }
    }
    // serde_json objects are maps; reassign through normalized so missing
    // arrays become explicit, matching the plane schema's defaulted wire body.
    Ok(normalized)
}

fn queue_ack_payload(args: &[String]) -> Result<serde_json::Value, String> {
    let file = arg(args, "--file").ok_or("queues ack requires --file <json|->")?;
    let raw = if file == "-" {
        read_bounded_stdin_utf8(
            PLANE_JSON_BODY_MAX_BYTES,
            "queue acknowledgements JSON from stdin",
        )?
    } else {
        read_bounded_file_utf8(
            Path::new(file),
            PLANE_JSON_BODY_MAX_BYTES,
            "queue acknowledgements JSON file",
        )?
    };
    let parsed: serde_json::Value =
        serde_json::from_str(&raw).map_err(|error| format!("acknowledgements JSON: {error}"))?;
    normalize_queue_ack_payload(parsed)
}

fn queue_op_submit_error(action: &str, err: String, idempotent: bool) -> String {
    if err.contains("plane request failed") || err.contains("read plane response") {
        let retry_note = if idempotent {
            "bounded idempotent retries were already exhausted; inspect the plane op ledger before changing the desired state"
        } else {
            "this CLI does not retry that submission automatically (send can duplicate messages and pull can lease additional messages)"
        };
        format!(
            "queues {action} submission transport failed; outcome is unknown because the plane may have accepted the op before the failure; {retry_note}. Details: {err}"
        )
    } else {
        err
    }
}

async fn submit_queue_op(
    client: &of_local::plane::PlaneClient,
    path: &str,
    body: serde_json::Value,
    action: &str,
    idempotent: bool,
) -> Result<serde_json::Value, String> {
    let submitted = if idempotent {
        client.post_idempotent(path, body).await
    } else {
        client.post(path, body).await
    };
    submitted.map_err(|err| queue_op_submit_error(action, err, idempotent))
}

async fn wait_submitted_queue_op(
    client: &of_local::plane::PlaneClient,
    cell: &str,
    submitted: &serde_json::Value,
    wait_ms: u64,
    kind: &str,
) -> Result<serde_json::Value, String> {
    let op_id = submitted
        .get("opId")
        .or_else(|| submitted.get("id"))
        .and_then(|v| v.as_str())
        .ok_or("plane response has no op id")?;
    wait_plane_op(client, cell, op_id, wait_ms, "queues", kind).await
}

async fn cmd_queue_data(args: &[String], pos: &[String]) -> Result<(), String> {
    let action = pos.first().map(String::as_str).unwrap_or("");
    validate_queue_action_arity(pos, action)?;
    let options = queue_option_args(args);
    validate_queue_action_options(options, pos, action)?;
    let (client, cell, team) = plane_context(options).await?;
    let base = format!("/api/v1/cells/{cell}/queues");
    let wanted = pos.get(1).expect("arity checked");
    let queue_id = queue_resource_id(&client, &base, &team, wanted).await?;
    let queue_seg = of_local::plane::id_segment(&queue_id)?;
    match action {
        "update" => {
            let delay = queue_delivery_delay(options)?
                .ok_or("queues update requires --delivery-delay-seconds <n>")?;
            print_json(
                &client
                    .patch(
                        &format!("{base}/{queue_seg}"),
                        serde_json::json!({"deliveryDelaySeconds": delay}),
                    )
                    .await?,
            );
        }
        "send" => {
            let (body, content_type, delay) = queue_send_parts(options, pos)?;
            let wait_ms = cell_op_wait_ms(options)?;
            let submitted = submit_queue_op(
                &client,
                &format!("{base}/{queue_seg}/messages"),
                serde_json::json!({
                    "messages": [{
                        "body": body,
                        "contentType": content_type,
                        "delaySecs": delay,
                    }]
                }),
                "send",
                false,
            )
            .await?;
            print_json(
                &wait_submitted_queue_op(&client, &cell, &submitted, wait_ms, "QUEUE_SEND").await?,
            );
        }
        "stats" => {
            print_json(&client.get(&format!("{base}/{queue_seg}/stats")).await?);
        }
        _ => unreachable!("queue arity validation rejects unknown actions"),
    }
    Ok(())
}

async fn cmd_queues(args: &[String]) -> Result<(), String> {
    validate_queue_option_syntax(args)?;
    let pos = positional(args);
    let action = pos.first().map(String::as_str).unwrap_or("");
    if matches!(action, "consumer" | "pull" | "ack") {
        return cmd_queue_http(args, &pos).await;
    }
    if matches!(action, "update" | "send" | "stats") {
        return cmd_queue_data(args, &pos).await;
    }
    validate_queue_action_arity(&pos, action)?;
    let options = queue_option_args(args);
    validate_queue_action_options(options, &pos, action)?;
    let (client, cell, team) = plane_context(options).await?;
    let base = format!("/api/v1/cells/{cell}/queues");
    match action {
        "list" | "ls" => {
            print_json(&resource_list(&client, &format!("{base}?teamId={team}")).await?)
        }
        "create" => {
            let name = pos.get(1).expect("arity checked");
            of_local::plane::valid_plane_id("queue name", name)?;
            let mut body = serde_json::json!({"teamId": team, "name": name});
            if let Some(delay) = queue_delivery_delay(options)? {
                body["deliveryDelaySeconds"] = serde_json::json!(delay);
            }
            print_json(&client.post(&base, body).await?);
        }
        "delete" | "rm" => {
            let wanted = pos.get(1).expect("arity checked");
            let list = resource_list(&client, &format!("{base}?teamId={team}")).await?;
            let id = of_local::plane::resolve_named_resource(
                &list, "queues", "queue_id", "name", wanted,
            )?;
            let segment = of_local::plane::id_segment(&id)?;
            let submitted = client.delete(&format!("{base}/{segment}")).await?;
            if let Some(op_id) = submitted.get("opId").and_then(|v| v.as_str()) {
                let wait_ms = cell_op_wait_ms(options)?;
                print_json(&wait_plane_op(&client, &cell, op_id, wait_ms, "queues", "DROP").await?);
            } else {
                print_json(&submitted);
            }
        }
        _ => unreachable!("queue arity validation rejects unknown actions"),
    }
    Ok(())
}

fn fresh_version_id() -> Result<String, String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 8];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "system randomness unavailable".to_string())?;
    Ok(format!(
        "of-{}-{}",
        chrono::Utc::now().timestamp_millis(),
        hex::encode(bytes)
    ))
}

/// Add operator-actionable context to plane transport/auth failures without
/// hiding local validation errors. The plane client never includes the
/// bearer token in these strings, and this wrapper must preserve that.
fn deploy_plane_error(profile: &of_local::plane::PlaneProfile, err: &str) -> String {
    if err.contains("plane request failed:") {
        return format!(
            "control-plane deploy could not reach the plane at {}: {err}; check the target site and network, then retry (deploy steps are idempotent)",
            profile.url
        );
    }
    if err.contains("plane API HTTP 401") {
        return format!(
            "control-plane deploy failed: {INVALID_CREDENTIAL_HINT}; run `of login` again with a valid credential. Details: {err}"
        );
    }
    if err.contains("plane API HTTP 403") {
        return format!(
            "control-plane deploy failed: the selected credential is missing permission for a deploy step; use a key with the scope named by the plane (a minimal worker deploy needs workers:read and workers:write) or run `of login` with a broader credential. Details: {err}"
        );
    }
    err.to_string()
}

async fn cmd_deploy_plane(
    args: &[String],
    dir: &str,
    preview: bool,
    overrides: &of_local::worker_pkg::DeployOverrides,
    secrets: &std::collections::BTreeMap<String, String>,
    dry_run: bool,
    profile: &of_local::plane::PlaneProfile,
) -> Result<(), String> {
    cmd_deploy_plane_inner(args, dir, preview, overrides, secrets, dry_run, profile)
        .await
        .map_err(|e| deploy_plane_error(profile, &e))
}

/// Minimal control-plane deploy path. The client still performs the wrangler
/// normalization/bundling pipeline (`gather_dir...`), then uploads runnable
/// JavaScript module sources for the plane's canonical server-side bundle.
/// Features that need resource-id translation or asset upload are rejected
/// explicitly rather than silently dropped.
async fn cmd_deploy_plane_inner(
    args: &[String],
    dir: &str,
    preview: bool,
    overrides: &of_local::worker_pkg::DeployOverrides,
    secrets: &std::collections::BTreeMap<String, String>,
    dry_run: bool,
    profile: &of_local::plane::PlaneProfile,
) -> Result<(), String> {
    if preview {
        return Err("control-plane deploy does not support --preview yet".into());
    }
    if let Some(tag) = &overrides.tag {
        of_local::plane::validate_plane_version_tag(tag)?;
    }
    let g = of_local::worker_pkg::gather_dir_for_env_preview_sandbox(
        Path::new(dir),
        overrides.env_name.as_deref(),
        preview,
        overrides.config_sandbox,
    )
    .map_err(|e| e.to_string())?;
    if dry_run {
        let s = of_local::worker_pkg::summarize(&g, overrides).map_err(|e| e.to_string())?;
        println!("{}", serde_json::to_string_pretty(&s).unwrap_or_default());
        return Ok(());
    }
    let meta = serde_json::to_value(&g.meta).map_err(|e| e.to_string())?;
    let (config_hostnames, route_hostnames, custom_domains) =
        g.meta.control_plane_hostname_inputs();
    let hostname_plan =
        of_local::plane::plane_hostname_plan(&config_hostnames, &route_hostnames, &custom_domains)?;
    let name = overrides
        .name
        .clone()
        .or_else(|| {
            meta.get("name")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .ok_or("worker name missing after config normalization")?;
    of_local::plane::valid_plane_id("worker name", &name)?;
    let cell = profile
        .cell_id
        .as_deref()
        .ok_or("control-plane deploy has no cell; pass --cell <id> or run `of login` again")?;
    let team = profile
        .team_id
        .as_deref()
        .ok_or("control-plane deploy has no team; pass --team <id> or run `of login` again")?;
    of_local::plane::valid_plane_id("cell id", cell)?;
    of_local::plane::valid_plane_id("team id", team)?;

    let empty_map = serde_json::Map::new();
    let explicit_modules = meta
        .get("modules")
        .and_then(|v| v.as_object())
        .unwrap_or(&empty_map);
    let mut modules = Vec::new();
    for (path, bytes) in &g.files {
        let explicit = explicit_modules.get(path).and_then(|v| v.as_str());
        let ty = of_local::plane::module_type_for(path, explicit)?;
        if bytes.is_empty() {
            return Err(format!(
                "module '{path}' is empty; the plane requires non-empty source text"
            ));
        }
        let text = String::from_utf8(bytes.clone())
            .map_err(|_| format!("module '{path}' is not valid UTF-8"))?;
        modules.push(serde_json::json!({"name": path, "type": ty, "text": text}));
    }
    modules.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    let workflow_declarations =
        of_local::plane::plane_workflow_declarations(meta.get("workflows"))?;
    if !workflow_declarations.is_empty() {
        let esm_sources = modules
            .iter()
            .filter(|module| module.get("type").and_then(|v| v.as_str()) == Some("esModule"))
            .filter_map(|module| module.get("text").and_then(|v| v.as_str()))
            .collect::<Vec<_>>()
            .join("\n");
        for declaration in &workflow_declarations {
            if declaration
                .script_name
                .as_deref()
                .is_none_or(|script| script == name)
            {
                of_local::worker_pkg::validate_workflow_entrypoint_class(
                    &esm_sources,
                    &declaration.class_name,
                )
                .map_err(|e| format!("workflow '{}': {e}", declaration.name))?;
            }
        }
    }

    let vars = of_local::plane::plane_vars_from_meta(&meta, &overrides.vars)?;
    let secret_uploads = of_local::plane::secret_upload_plan(meta.get("secrets"), secrets)?;
    let required_secret_keys: Vec<String> = meta
        .get("secrets")
        .and_then(|v| v.as_object())
        .map(|obj| obj.keys().cloned().collect())
        .unwrap_or_default();
    for key in secret_uploads.keys().chain(required_secret_keys.iter()) {
        if vars.contains_key(key) {
            return Err(format!(
                "secret binding '{key}' conflicts with a vars binding in this deploy"
            ));
        }
    }
    let main_module = meta
        .get("mainModule")
        .and_then(|v| v.as_str())
        .ok_or("mainModule missing after config normalization")?;
    let client = of_local::plane::PlaneClient::new(profile)?;
    let mut resource_plan = of_local::plane::plan_plane_bindings(
        &client,
        cell,
        team,
        &name,
        meta.get("bindings").unwrap_or(&serde_json::Value::Null),
    )
    .await?;
    let durable_objects = of_local::plane::translate_plane_durable_objects(
        &client,
        cell,
        team,
        &name,
        meta.get("durableObjectBindings"),
        meta.get("durableObjectMigrations"),
    )
    .await?;
    of_local::plane::plan_plane_queue_consumers(
        &client,
        cell,
        team,
        meta.get("queueConsumers"),
        &mut resource_plan,
    )
    .await?;
    let version_metadata = of_local::plane::plane_version_metadata(
        meta.get("bindings").unwrap_or(&serde_json::Value::Null),
    )?;
    let tail_consumers = of_local::plane::translate_plane_tail_consumers(
        &client,
        cell,
        team,
        &name,
        meta.get("tailConsumers"),
        "tailConsumers",
    )
    .await?;
    let streaming_tail_consumers = of_local::plane::translate_plane_tail_consumers(
        &client,
        cell,
        team,
        &name,
        meta.get("streamingTailConsumers"),
        "streamingTailConsumers",
    )
    .await?;
    if let Some(dup) = tail_consumers
        .iter()
        .find(|id| streaming_tail_consumers.contains(id))
    {
        return Err(format!(
            "worker '{dup}' cannot be both a tail consumer and a streaming tail consumer"
        ));
    }
    let observability = meta
        .get("observability")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    of_local::plane::validate_plane_observability(&observability)?;
    let quotas = meta
        .get("quotas")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    of_local::plane::validate_plane_quotas(&quotas)?;
    let assets_config = of_local::plane::plane_assets_config(meta.get("assets"))?;
    if let Some(pending) = &g.pending_assets {
        of_local::plane::validate_plane_assets_payload(pending)?;
    }
    let planned_bindings = resource_plan.bindings();
    if let Some(assets) = &assets_config {
        g.pending_assets
            .as_ref()
            .ok_or("internal error: assets config without scanned asset content")?;
        if planned_bindings
            .iter()
            .chain(durable_objects.bindings.iter())
            .any(|b| b.get("name").and_then(|v| v.as_str()) == Some(assets.binding.as_str()))
        {
            return Err(format!(
                "binding name '{}' is declared more than once",
                assets.binding
            ));
        }
        if planned_bindings.len() + durable_objects.bindings.len() >= 64 {
            return Err("control-plane deploy accepts at most 64 resource bindings".into());
        }
    }
    let planned_assets_bindings = planned_bindings
        .iter()
        .chain(durable_objects.bindings.iter())
        .filter(|binding| binding.get("type").and_then(|v| v.as_str()) == Some("ASSETS"))
        .count()
        + usize::from(assets_config.is_some());
    if assets_config
        .as_ref()
        .is_some_and(|assets| assets.routing.is_some())
        && planned_assets_bindings > 1
    {
        return Err(
            "control-plane deploy cannot combine precomputed asset bindings with assetsFirst/runWorkerFirst routing yet; deploy them without routing or use a single directory assets binding"
                .into(),
        );
    }
    let mut env_names = std::collections::BTreeSet::new();
    {
        for key in vars.keys() {
            env_names.insert(key.clone());
        }
        for key in secret_uploads.keys().chain(required_secret_keys.iter()) {
            env_names.insert(key.clone());
        }
        if let Some(version_metadata) = &version_metadata {
            if !env_names.insert(version_metadata.clone()) {
                return Err("versionMetadata binding conflicts with another env binding".into());
            }
        }
        for binding in planned_bindings
            .iter()
            .chain(durable_objects.bindings.iter())
        {
            let name = binding
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or("internal error: binding without name")?;
            if !env_names.insert(name.to_string()) {
                return Err(format!(
                    "binding name '{name}' conflicts with another env binding"
                ));
            }
        }
        if let Some(assets) = &assets_config {
            if !env_names.insert(assets.binding.clone()) {
                return Err(format!(
                    "binding name '{}' conflicts with another env binding",
                    assets.binding
                ));
            }
        }
        for workflow in &workflow_declarations {
            if !env_names.insert(workflow.binding.clone()) {
                return Err(format!(
                    "workflow binding '{}' conflicts with another env binding",
                    workflow.binding
                ));
            }
        }
    }
    let worker_path = format!("/api/v1/cells/{cell}/teams/{team}/workers/{name}");
    let mut worker_exists = false;
    let mut worker_has_active_version = false;
    let mut existing_hostname_rows: Vec<serde_json::Value> = Vec::new();
    match client.get(&worker_path).await {
        Ok(existing) => {
            worker_exists = true;
            if let Some(rows) = existing.get("hostnames").and_then(|v| v.as_array()) {
                existing_hostname_rows = rows.clone();
            }
            let active_id = existing
                .get("worker")
                .and_then(|w| w.get("activeVersionId"))
                .and_then(|v| v.as_str());
            worker_has_active_version = active_id.is_some();
            let active_version = active_id.and_then(|id| {
                existing
                    .get("versions")
                    .and_then(|v| v.as_array())
                    .and_then(|versions| {
                        versions
                            .iter()
                            .find(|v| v.get("versionId").and_then(|x| x.as_str()) == Some(id))
                    })
            });
            let rich_active_version = active_version.is_some_and(|version| {
                let unsupported_binding = version
                    .get("bindings")
                    .and_then(|v| v.as_array())
                    .is_some_and(|bindings| {
                        bindings.iter().any(|binding| {
                            !matches!(
                                binding.get("type").and_then(|v| v.as_str()),
                                Some("KV")
                                    | Some("R2")
                                    | Some("D1")
                                    | Some("QUEUE")
                                    | Some("K2")
                                    | Some("SERVICE")
                                    | Some("ASSETS")
                                    | Some("WORKER_LOADER")
                                    | Some("UNSAFE_EVAL")
                                    | Some("IMAGES")
                                    | Some("BROWSER")
                                    | Some("ANALYTICS_ENGINE")
                                    | Some("RATELIMIT")
                                    | Some("SEND_EMAIL")
                                    | Some("FLAGSHIP")
                                    | Some("VECTORIZE")
                                    | Some("SECRETS_STORE")
                                    | Some("DO")
                            )
                        })
                    });
                unsupported_binding || version.get("cache").is_some_and(|v| !v.is_null())
            });
            if rich_active_version {
                return Err(
                    "existing worker has control-plane features this CLI cannot reproduce yet; refusing to replace them"
                        .into(),
                );
            }
            // Workflow declarations are mutable plane rows outside the
            // version body. Check rows that will survive this deploy
            // before any mutation so a stale declaration cannot fail
            // activation after assets/secrets were already changed.
            let declared_workflows: std::collections::BTreeSet<&str> = workflow_declarations
                .iter()
                .map(|workflow| workflow.name.as_str())
                .collect();
            let existing_workflows = client
                .get(&format!(
                    "/api/v1/cells/{cell}/teams/{team}/workers/{name}/workflows"
                ))
                .await?;
            if let Some(rows) = existing_workflows
                .get("workflows")
                .and_then(|v| v.as_array())
            {
                for row in rows {
                    let row_name = row.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    if declared_workflows.contains(row_name) {
                        continue;
                    }
                    if let Some(binding) = row.get("binding").and_then(|v| v.as_str()) {
                        if env_names.contains(binding) {
                            return Err(format!(
                                "existing workflow declaration '{row_name}' uses binding '{binding}', which conflicts with the new version env bindings; remove it with `of workflows delete` or change the config before deploying"
                            ));
                        }
                    }
                }
            }
        }
        Err(err) if err.contains("HTTP 404") => {}
        Err(err) => return Err(err),
    }
    let hostnames_to_claim = of_local::plane::reconcile_plane_hostnames(
        &hostname_plan,
        worker_exists,
        &existing_hostname_rows,
    )?;
    if !required_secret_keys.is_empty() {
        let mut available: std::collections::BTreeSet<String> =
            secret_uploads.keys().cloned().collect();
        if worker_exists {
            let secret_base = format!("/api/v1/cells/{cell}/teams/{team}/workers/{name}/secrets");
            let existing = client.get(&secret_base).await?;
            if let Some(keys) = existing.get("keys").and_then(|v| v.as_array()) {
                for key in keys.iter().filter_map(|v| v.as_str()) {
                    available.insert(key.to_string());
                }
            }
        }
        for key in &required_secret_keys {
            if !available.contains(key) {
                return Err(format!(
                    "secret binding '{key}' has no control-plane value; provide its ref in --secrets-file or run `of secret put --worker {name} {key}` first"
                ));
            }
        }
    }
    let flagship_bindings = of_local::plane::plane_flagship_binding_apps(
        meta.get("bindings").unwrap_or(&serde_json::Value::Null),
    )?;
    let local_flagship_ids: std::collections::BTreeSet<String> = g
        .flagship_apps
        .as_ref()
        .map(|apps| {
            apps.iter()
                .map(|app| app.app_id.clone())
                .collect::<std::collections::BTreeSet<_>>()
        })
        .unwrap_or_default();
    for app_id in &local_flagship_ids {
        if !of_local::plane::valid_plane_flagship_app_id(app_id) {
            return Err(format!(
                "flagship app '{app_id}' does not match the plane app-id charset"
            ));
        }
    }
    if !flagship_bindings.is_empty() {
        let required: std::collections::BTreeSet<String> =
            flagship_bindings.values().cloned().collect();
        let missing = of_local::plane::missing_plane_flagship_apps(
            &client,
            cell,
            team,
            &required,
            &local_flagship_ids,
        )
        .await?;
        if !missing.is_empty() {
            return Err(format!(
                "Flagship app '{}' is not declared in the control-plane app store; create it first or provide it in flagship.json",
                missing.join("', '")
            ));
        }
    }
    let mut script_targets = std::collections::BTreeSet::new();
    for declaration in &workflow_declarations {
        if let Some(script) = &declaration.script_name {
            if script != &name {
                script_targets.insert(script.as_str());
            }
        }
    }
    for target in script_targets {
        let target_detail = client
            .get(&format!("/api/v1/cells/{cell}/teams/{team}/workers/{target}"))
            .await
            .map_err(|e| {
                format!("workflow scriptName worker '{target}' is not an active control-plane worker: {e}")
            })?;
        let active = target_detail.get("worker").is_some_and(|worker| {
            worker.get("status").and_then(|v| v.as_str()) == Some("ACTIVE")
                && worker
                    .get("activeVersionId")
                    .and_then(|v| v.as_str())
                    .is_some()
        });
        if !active {
            return Err(format!(
                "workflow scriptName worker '{target}' must be an ACTIVE control-plane worker with an active version before it can define a workflow"
            ));
        }
    }
    let version_id = fresh_version_id()?;
    // Every validation and read-only lookup above has passed. Provision only
    // the missing resources planned from the fetched metadata, then build the
    // version body with the resolved ids.
    let provisioning =
        of_local::plane::execute_plane_resource_plan(&client, cell, team, &mut resource_plan)
            .await?;
    macro_rules! deploy_step {
        ($expr:expr) => {
            match $expr {
                Ok(value) => value,
                Err(err) => return Err(provisioning.append_error_context(err)),
            }
        };
    }
    let mut bindings = resource_plan.bindings();
    bindings.extend(durable_objects.bindings.clone());
    if let Some(assets) = &assets_config {
        let pending = g
            .pending_assets
            .as_ref()
            .ok_or("internal error: assets config without scanned asset content")?;
        bindings.push(serde_json::json!({
            "name": assets.binding,
            "type": "ASSETS",
            "resourceId": pending.manifest_digest,
            "permissionRead": true,
            "permissionWrite": false,
        }));
    }
    let queue_consumers = resource_plan.queue_consumers();
    let mut body = serde_json::json!({
        "versionId": version_id,
        "mainModule": main_module,
        "modules": modules,
        "compatibilityDate": meta.get("compatibilityDate").cloned().unwrap_or_else(|| serde_json::json!("2025-01-01")),
        "compatibilityFlags": meta.get("compatibilityFlags").cloned().unwrap_or_else(|| serde_json::json!([])),
        "crons": meta.get("crons").cloned().unwrap_or_else(|| serde_json::json!([])),
        "queueConsumers": queue_consumers,
        "tailConsumers": tail_consumers,
        "streamingTailConsumers": streaming_tail_consumers,
        "versionMetadata": version_metadata,
        "observability": observability,
        "bindings": bindings,
        "activate": true,
        "publish": true,
    });
    if let Some(tag) = overrides.tag.as_deref().filter(|tag| !tag.is_empty()) {
        body["tag"] = serde_json::json!(tag);
    }
    if !quotas.is_null() {
        body["quotas"] = quotas;
    }
    if !durable_objects.classes.is_empty() {
        body["durableObjectClasses"] = serde_json::json!(durable_objects
            .classes
            .iter()
            .map(|class| serde_json::json!({
                "className": class.class_name,
                "enableSql": class.enable_sql,
            }))
            .collect::<Vec<_>>());
    }
    if let Some(assets) = &assets_config {
        if let Some(routing) = assets.routing {
            body["assetsRouting"] = serde_json::json!(routing);
        }
        if !assets.run_worker_first.is_empty() {
            body["assetsRunWorkerFirst"] = serde_json::json!(assets.run_worker_first);
        }
        if let Some(base_path) = &assets.base_path {
            body["assetsBasePath"] = serde_json::json!(base_path);
        }
    }
    // deploy-source treats an absent `vars` key as "inherit current rows".
    // Use that safer behavior for a worker whose config declares no vars;
    // once vars are declared the config is authoritative for the whole set.
    if !vars.is_empty() {
        body["vars"] = serde_json::Value::Object(vars);
    }
    // The plane answers a repeat create with 409 OF_WORKER_CONFLICT, so only
    // create a worker the lookup above did not find; a redeploy goes straight
    // to deploy-source, which uploads and activates a new version.
    if !worker_exists {
        deploy_step!(
            client
                .post(
                    &format!("/api/v1/cells/{cell}/workers"),
                    serde_json::json!({
                        "teamId": team,
                        "name": name,
                        "entrypoint": main_module,
                        "compatibilityDate": body["compatibilityDate"],
                    }),
                )
                .await
        );
    }
    let mut hostnames_attached = 0usize;
    let mut hostnames_pending: Vec<&String> = hostnames_to_claim.iter().collect();
    // With no active version there is no old deployment that could start
    // receiving traffic at a new hostname. Attach before activation so a
    // hostname conflict fails before the new version becomes live.
    if !worker_has_active_version {
        for hostname in hostnames_pending.drain(..) {
            deploy_step!(
                client
                    .post(
                        &format!("{worker_path}/hostnames"),
                        serde_json::json!({"hostname": hostname}),
                    )
                    .await
            );
            hostnames_attached += 1;
        }
    }
    let workflows_synced = deploy_step!(
        of_local::plane::upsert_plane_workflows(&client, cell, team, &name, &workflow_declarations)
            .await
    );
    let flagship_apps_synced = if let Some(apps) = &g.flagship_apps {
        deploy_step!(of_local::plane::upsert_plane_flagship_apps(&client, cell, team, apps).await)
    } else {
        0
    };
    let asset_object_count = g.pending_assets.as_ref().map(|pending| {
        pending
            .objects
            .iter()
            .map(|(digest, _)| digest)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    });
    if let Some(pending) = &g.pending_assets {
        let mut objects = std::collections::BTreeMap::new();
        for (digest, bytes) in &pending.objects {
            objects.insert(digest.clone(), bytes);
        }
        for (digest, bytes) in objects {
            deploy_step!(
                client
                    .put_bytes(
                        &format!("/api/v1/cells/{cell}/teams/{team}/assets/objects/{digest}"),
                        bytes,
                        "application/octet-stream",
                    )
                    .await
            );
        }
        deploy_step!(
            client
                .put_bytes(
                    &format!(
                        "/api/v1/cells/{cell}/teams/{team}/assets/manifests/{}",
                        pending.manifest_digest
                    ),
                    &pending.manifest_bytes,
                    "application/json",
                )
                .await
        );
    }
    if !secret_uploads.is_empty() {
        let secret_base = format!("/api/v1/cells/{cell}/teams/{team}/workers/{name}/secrets");
        for (key, value) in &secret_uploads {
            let segment = deploy_step!(of_local::plane::id_segment(key));
            deploy_step!(
                client
                    .put(
                        &format!("{secret_base}/{segment}"),
                        serde_json::json!({"value": value}),
                    )
                    .await
            );
        }
    }
    let deployed = deploy_step!(
        client
            .post(
                &format!("/api/v1/cells/{cell}/teams/{team}/workers/{name}/deploy-source"),
                body,
            )
            .await
    );
    let urls: Vec<String> = hostname_plan
        .desired
        .iter()
        .map(|h| format!("https://{h}"))
        .collect();
    for hostname in hostnames_pending {
        deploy_step!(
            client
                .post(
                    &format!("{worker_path}/hostnames"),
                    serde_json::json!({"hostname": hostname}),
                )
                .await
        );
        hostnames_attached += 1;
    }
    if !args.iter().any(|a| a == "--json") {
        let version = deployed
            .get("version")
            .and_then(|v| v.get("versionId"))
            .and_then(|v| v.as_str())
            .unwrap_or("?");
        let activated = deployed.get("activated").and_then(|v| v.as_bool()) != Some(false);
        if activated {
            println!("✓ Deployed {name}");
        } else {
            println!("✓ Uploaded {name} (not activated)");
        }
        println!("  version    {}", sanitize_terminal_text(version));
        for url in &urls {
            println!("  url        {url}");
        }
        if !secret_uploads.is_empty() {
            println!("  secrets    {} updated", secret_uploads.len());
        }
        if let Some(n) = asset_object_count.filter(|n| *n > 0) {
            println!("  assets     {n} files");
        }
        return Ok(());
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "worker": name,
            "cellId": cell,
            "teamId": team,
            "versionId": deployed.get("version").and_then(|v| v.get("versionId")),
            "bundleDigest": deployed.get("bundleDigest"),
            "activated": deployed.get("activated"),
            "revision": deployed.get("revision"),
            "secretsUploaded": secret_uploads.len(),
            "flagshipAppsSynced": flagship_apps_synced,
            "workflowsSynced": workflows_synced,
            "durableObjectClassesDeclared": durable_objects.classes.len(),
            "assetManifest": g.pending_assets.as_ref().map(|p| p.manifest_digest.clone()),
            "assetObjects": asset_object_count,
            "hostnamesAttached": hostnames_attached,
        }))
        .unwrap_or_default()
    );
    Ok(())
}

/// `of deploy` — two modes:
///   local   `of deploy --root <dir> <worker_dir>` (unchanged)
///   remote  `of deploy --url <http://host:port> --token-file <p>
///            [--secrets-file <path|->] [--var KEY:VALUE]…
///            [--name <n>] [--dry-run] <worker_dir>`
/// Secrets never appear in argv, logs, or error text.
async fn cmd_deploy(args: &[String]) -> Result<(), String> {
    use of_local::worker_pkg::{DeployOverrides, DeployUpload, UploadAssets};
    let pos = positional(args);
    let worker_dir = worker_dir_arg(&pos, "of deploy")?;
    let sandbox = config_sandbox(args)?;
    let dir = vite_prepare_dir(worker_dir, arg(args, "--env"), sandbox)?;
    let preview = args.iter().any(|a| a == "--preview");
    let overrides = DeployOverrides {
        name: arg(args, "--name").map(String::from),
        env_name: arg(args, "--env").map(String::from),
        vars: collect_vars(args)?,
        tag: arg(args, "--tag").map(String::from),
        is_preview: preview,
        config_sandbox: sandbox,
        ..Default::default()
    };
    let secrets = collect_secrets(args)?;
    let dry_run = args.iter().any(|a| a == "--dry-run");
    if preview && !secrets.is_empty() {
        // Secret values are tenant-level, not versioned: applying them
        // during a preview would change the currently serving version.
        return Err(
            "--preview cannot apply secret values (use `of secret put` or a normal deploy)".into(),
        );
    }
    if arg(args, "--url").is_some() && arg(args, "--root").is_some() {
        return Err("--url and --root are mutually exclusive".into());
    }
    check_deploy_target_flag_mix(args)?;

    if let Some(url) = arg(args, "--url") {
        // ---- remote mode: pack client-side, upload, server verifies
        let token_path =
            arg(args, "--token-file").ok_or("--url requires --token-file <path> (0600, 64-hex)")?;
        let token = of_local::keys::load_token_file(Path::new(token_path))
            .map_err(|e| format!("token file: {e}"))?;
        let g = of_local::worker_pkg::gather_dir_for_env_preview_sandbox(
            Path::new(&dir),
            overrides.env_name.as_deref(),
            preview,
            overrides.config_sandbox,
        )
        .map_err(|e| e.to_string())?;
        if dry_run {
            let s = of_local::worker_pkg::summarize(&g, &overrides).map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&s).unwrap_or_default());
            return Ok(());
        }
        let body = DeployUpload {
            modules: g
                .files
                .iter()
                .map(|(k, v)| {
                    use base64::Engine;
                    (
                        k.clone(),
                        base64::engine::general_purpose::STANDARD.encode(v),
                    )
                })
                .collect(),
            assets: g.pending_assets.as_ref().map(|p| {
                use base64::Engine;
                UploadAssets {
                    manifest: base64::engine::general_purpose::STANDARD.encode(&p.manifest_bytes),
                    objects: p
                        .objects
                        .iter()
                        .map(|(d, b)| {
                            (
                                d.clone(),
                                base64::engine::general_purpose::STANDARD.encode(b),
                            )
                        })
                        .collect(),
                }
            }),
            vars: overrides.vars.clone(),
            secrets,
            name: overrides.name.clone(),
            tag: overrides.tag.clone(),
            preview,
            meta: g.meta.clone(),
            flagship_apps: g.flagship_apps.clone(),
        };
        let wire = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
        let (status, text) = http_post_json(url, "/v1/deploy/upload", &token, &wire)?;
        if status != 200 {
            return Err(format!(
                "deploy rejected ({status}): {}",
                sanitize_terminal_text(&text)
            ));
        }
        println!("{}", sanitize_terminal_text(&text));
        return Ok(());
    }

    // ---- control-plane profile mode: `of deploy` without --root/--url.
    // Explicit per-invocation target fields win over the active profile;
    // the resolver errors instead of guessing when neither is complete.
    if arg(args, "--root").is_none() {
        let (_, profile) = selected_deploy_plane_profile(args)?;
        return cmd_deploy_plane(args, &dir, preview, &overrides, &secrets, dry_run, &profile)
            .await;
    }

    // ---- local mode (unchanged semantics + the new options)
    let root = root_of(args)?;
    let g = if dry_run {
        Some(
            of_local::worker_pkg::gather_dir_for_env_preview_sandbox(
                Path::new(&dir),
                overrides.env_name.as_deref(),
                preview,
                overrides.config_sandbox,
            )
            .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    if let Some(g) = g {
        let s = of_local::worker_pkg::summarize(&g, &overrides).map_err(|e| e.to_string())?;
        println!("{}", serde_json::to_string_pretty(&s).unwrap_or_default());
        return Ok(());
    }
    let r = direct(&root, |l| {
        if !secrets.is_empty() {
            let tenant = l.status()?.tenant_id.to_string();
            for (sref, value) in &secrets {
                l.put_secret(&tenant, sref, value)?;
            }
        }
        let deployed = if preview {
            l.deploy_preview(Path::new(&dir), &overrides)
        } else {
            l.deploy(Path::new(&dir), &overrides)
        };
        deployed.map(|r| {
            serde_json::json!({
                "versionId": r.version_id,
                "artifactDigest": r.artifact_digest,
                "revision": r.revision,
                "previewUrl": r.preview_url,
                "previewUrlExpiresAtUnixS": r.preview_url_expires_at_unix_s,
            })
        })
    })?;
    println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default());
    Ok(())
}

/// Repeated `--var KEY:VALUE` — non-secret vars only; values MAY
/// contain `:` (first colon splits). Secret values must never travel
/// argv — they come via `--secrets-file` or stdin.
fn collect_vars(args: &[String]) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut out = std::collections::BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--var" {
            let kv = args.get(i + 1).ok_or("--var requires KEY:VALUE")?;
            let Some((k, v)) = kv.split_once(':') else {
                return Err("--var requires KEY:VALUE".into());
            };
            if k.is_empty() {
                return Err("--var key must not be empty".into());
            }
            out.insert(k.to_string(), v.to_string());
            i += 2;
        } else {
            i += 1;
        }
    }
    Ok(out)
}

/// `--secrets-file <path>` (`-` = stdin), `.dev.vars` format —
/// `KEY=VALUE` lines, `#` comments. Secret VALUES are read from the
/// file/stream only and flow into the upload body or `put_secret`;
/// they never appear in errors, logs, or argv.
fn collect_secrets(args: &[String]) -> Result<std::collections::BTreeMap<String, String>, String> {
    let Some(path) = arg(args, "--secrets-file") else {
        return Ok(std::collections::BTreeMap::new());
    };
    let text = if path == "-" {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| format!("read secrets stdin: {e}"))?;
        s
    } else {
        std::fs::read_to_string(path).map_err(|e| format!("read secrets file: {e}"))?
    };
    of_local::devvars::parse(&text).map_err(|e| e.to_string())
}

/// Minimal sync HTTP POST (JSON) for the remote mgmt API — mirrors
/// `unix_http`: bounded connect/rw timeouts, one request, one
/// response. `http://` only — remote deployments should reach the
/// listener over an SSH tunnel or TLS-terminating proxy.
fn http_post_json(
    base_url: &str,
    path: &str,
    token: &[u8],
    body: &[u8],
) -> Result<(u16, String), String> {
    use std::io::{Read, Write};
    let authority = base_url
        .strip_prefix("http://")
        .ok_or("deploy --url supports http:// only (use an SSH tunnel or TLS proxy for remote targets)")?
        .trim_end_matches('/');
    let authority = authority.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err("--url must be http://host:port".into());
    }
    let sock_addr = std::net::ToSocketAddrs::to_socket_addrs(authority)
        .map_err(|e| format!("resolve {authority}: {e}"))?
        .next()
        .ok_or("url resolves to nothing")?;
    let mut stream =
        std::net::TcpStream::connect_timeout(&sock_addr, std::time::Duration::from_secs(10))
            .map_err(|e| format!("connect {authority}: {e}"))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(60)))
        .and_then(|_| stream.set_write_timeout(Some(std::time::Duration::from_secs(60))))
        .map_err(|e| e.to_string())?;
    let head = format!(
        "POST {path} HTTP/1.1\r\nhost: {authority}\r\nauthorization: Bearer {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        String::from_utf8_lossy(token),
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(body))
        .map_err(|e| format!("send: {e}"))?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf);
    let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Ok((status, body_out.to_string()))
}

async fn cmd_serve(args: &[String]) -> Result<(), String> {
    let root = root_of(args)?;
    let opts = of_local::serve::ServeOptions {
        mgmt_tcp: mgmt_tcp(args)?,
        supervise: args.iter().any(|a| a == "--supervise"),
        of_host_bin: arg(args, "--of-host-bin").map(PathBuf::from),
        of_provider_bin: arg(args, "--of-provider-bin").map(PathBuf::from),
        of_sql_bin: arg(args, "--of-sql-bin").map(PathBuf::from),
        extra_args: Vec::new(),
        stop: None,
        child_env: Vec::new(),
    };
    of_local::serve::run(&root, &opts)
        .await
        .map_err(|e| e.to_string())
}

/// `of dev` — one-command local development: init `.of/`, supervise
/// host/provider/sql, deploy, watch, redeploy. See `of_local::dev`.
async fn cmd_dev(args: &[String]) -> Result<(), String> {
    let pos = positional(args);
    let worker_dir = pos
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let test_mode = args.iter().any(|a| a == "--test");
    let state_root = arg(args, "--root").map(PathBuf::from);
    if state_root.is_some() && !test_mode {
        return Err(
            "--root requires --test (interactive `of dev` keeps state in <worker_dir>/.of)".into(),
        );
    }
    // `--var K=V` / `--var=K:V` / `--var K:V`, repeatable.
    let mut vars = std::collections::BTreeMap::new();
    {
        let mut i = 0;
        while i < args.len() {
            let value: Option<String> = if args[i] == "--var" {
                args.get(i + 1).cloned()
            } else {
                args[i].strip_prefix("--var=").map(str::to_string)
            };
            if let Some(v) = value {
                let (k, val) = of_local::dev::parse_var_flag(&v).map_err(|e| e.to_string())?;
                vars.insert(k, val);
                if args[i] == "--var" {
                    i += 1;
                }
            }
            i += 1;
        }
    }
    let opts = of_local::dev::DevOptions {
        worker_dir,
        env_name: arg(args, "--env").map(String::from),
        listen: arg(args, "--listen").map(String::from),
        no_watch: args.iter().any(|a| a == "--no-watch"),
        workerd: arg(args, "--workerd").map(PathBuf::from),
        stub: args.iter().any(|a| a == "--stub"),
        allow_unpinned_workerd: args.iter().any(|a| a == "--allow-unpinned-workerd"),
        of_host_bin: arg(args, "--of-host-bin").map(PathBuf::from),
        of_provider_bin: arg(args, "--of-provider-bin").map(PathBuf::from),
        of_sql_bin: arg(args, "--of-sql-bin").map(PathBuf::from),
        facade_dist: arg(args, "--facade-dist").map(PathBuf::from),
        stop: None,
        // Test mode always streams JSON logs (see dev::start).
        print_logs: test_mode || !args.iter().any(|a| a == "--no-logs"),
        no_color: args.iter().any(|a| a == "--no-color"),
        verbose: args.iter().any(|a| a == "--verbose" || a == "-v"),
        test_mode,
        state_root,
        vars,
    };
    let gitignored = std::fs::read_to_string(opts.worker_dir.join(".gitignore")).is_ok_and(|g| {
        g.lines()
            .any(|l| matches!(l.trim(), ".of" | ".of/" | "/.of" | "/.of/"))
    });
    let session = of_local::dev::run(opts).await.map_err(|e| e.to_string())?;
    let s = &session.summary;
    if test_mode {
        // The one machine-readable stdout line; everything after it
        // on stdout is a JSON worker-log record. Human status is on
        // stderr (the dev banner below is skipped entirely).
        println!("{}", of_local::dev::ready_line(s));
        let _ = std::io::stdout().flush();
        return session.wait().await.map_err(|e| e.to_string());
    }
    println!("dev server ready in {:.1}s", s.ready_after.as_secs_f64());
    println!("  url:    {}", s.url);
    println!("  worker: {}", s.worker_name);
    if let Some(env) = &s.environment {
        println!("  env:    {env}");
    }
    let verbose = args.iter().any(|a| a == "--verbose" || a == "-v");
    if verbose {
        println!("  runtime: {}", s.runtime);
    }
    if !s.bindings.is_empty() {
        println!("bindings:");
        for line in &s.bindings {
            println!("  {line}");
        }
    }
    if verbose {
        // Internal host control listener (readyz/healthz/log tail).
        println!("control: {}", s.control_base);
    }
    if !gitignored {
        println!("tip: add `.of/` to .gitignore");
    }
    println!("press Ctrl+C to stop");
    session.wait().await.map_err(|e| e.to_string())
}

async fn cmd_delete_plane(args: &[String]) -> Result<(), String> {
    if !positional(args).is_empty() {
        return Err("of delete uses --worker <name> and takes no positional arguments".into());
    }
    let (client, base) = plane_worker_base(args).await?;
    print_json(&client.delete(&base).await?);
    Ok(())
}

/// `of tail` - foreground live tail against the control-plane SSE
/// endpoint. Unlike `of logs`, this command is plane-only: local
/// standalone semantics remain on `of logs --root`.
async fn cmd_tail(args: &[String]) -> Result<(), String> {
    if arg(args, "--root").is_some() {
        return Err(
            "of tail is a control-plane command; use `of logs --root` for local logs".into(),
        );
    }
    let pos = positional(args);
    if pos.len() != 1 {
        return Err("of tail requires exactly one <worker> positional argument".into());
    }
    let worker = &pos[0];
    of_local::plane::valid_plane_id("worker name", worker)?;
    let level = arg(args, "--level").map(String::from);
    if let Some(l) = &level {
        if !matches!(
            l.as_str(),
            "debug" | "info" | "log" | "warn" | "error" | "platform"
        ) {
            return Err("--level must be debug|info|log|warn|error|platform".into());
        }
    }
    let format = of_local::plane_tail::TailFormat::parse(arg(args, "--format"))?;
    let status = arg(args, "--status").map(String::from);
    let search = arg(args, "--search").map(String::from);
    let (client, _cell, team) = plane_context(args).await?;
    let worker_id = format!("{team}:{worker}");
    let path = of_local::plane_tail::tail_path(
        &worker_id,
        level.as_deref(),
        status.as_deref(),
        search.as_deref(),
    );
    let mut out = std::io::stdout().lock();
    of_local::plane_tail::tail_run(&mut out, &client, &path, format).await
}

/// Standalone `of delete --root <dir> --worker <name>`: remove the
/// worker from local state and publish signed tombstones for every
/// DO class key it ever served, so the host sweep purges those
/// storage directories (#438 -- the purge path after a worker
/// rename). Same shape as the plane response (`deleted: true`).
fn cmd_delete_local(root: &Path, args: &[String]) -> Result<(), String> {
    if !positional(args).is_empty() {
        return Err("of delete uses --worker <name> and takes no positional arguments".into());
    }
    let worker = arg(args, "--worker").ok_or("--worker required")?;
    let revision = direct(root, |l| l.delete_worker(worker))?;
    print_json(&serde_json::json!({
        "deleted": true,
        "worker": worker,
        "revision": revision,
    }));
    Ok(())
}

async fn cmd_logs_plane(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "--follow") {
        return Err("control-plane logs do not support --follow yet; the plane currently exposes bounded snapshots".into());
    }
    if arg(args, "--since").is_some() || arg(args, "--level").is_some() {
        return Err("control-plane logs do not support --since/--level filters yet".into());
    }
    if !positional(args).is_empty() {
        return Err("control-plane logs use --worker <name> and take no positional worker".into());
    }
    let worker = plane_worker_name(args)?;
    let (client, cell, team) = plane_context(args).await?;
    let limit = match arg(args, "--limit") {
        Some(raw) => raw
            .parse::<u32>()
            .map_err(|e| format!("--limit: {e}"))?
            .clamp(1, 1000),
        None => 100,
    };
    let out = client
        .get(&format!(
            "/api/v1/cells/{cell}/logs?workerId={team}%3A{worker}&limit={limit}"
        ))
        .await?;
    if args.iter().any(|a| a == "--json") {
        // Explicit machine-readable opt-in: today's pretty-printed
        // snapshot, unchanged. This matches the local-mode `--json`
        // flag semantics (`of logs --root`).
        print_json(&out);
        return Ok(());
    }
    // Default: compact one-line-per-record human rows, mirroring
    // `of tail` pretty output. An unrecognized response shape keeps
    // the JSON document rather than dropping fields into a guess.
    match of_local::logtail::format_plane_logs(&out) {
        Some(text) => {
            if !text.is_empty() {
                println!("{text}");
            }
        }
        None => print_json(&out),
    }
    Ok(())
}

async fn cmd_hostnames_plane(args: &[String], sub: &str) -> Result<(), String> {
    let (client, base) = plane_worker_base(args).await?;
    let pos = positional(args);
    match sub {
        "ls" => {
            if !pos.is_empty() {
                return Err("control-plane hostnames ls takes no positional arguments".into());
            }
            let detail = client.get(&base).await?;
            print_json(&serde_json::json!({
                "hostnames": detail.get("hostnames").cloned().unwrap_or_else(|| serde_json::json!([]))
            }));
        }
        "add" | "rm" => {
            if pos.len() != 1 {
                return Err("control-plane hostnames add|rm requires exactly one hostname".into());
            }
            let hostname = &pos[0];
            of_local::plane::validate_hostname_input(hostname)?;
            let segment = of_local::plane::id_segment(hostname)?;
            let out = if sub == "add" {
                client
                    .post(
                        &format!("{base}/hostnames"),
                        serde_json::json!({"hostname": hostname}),
                    )
                    .await?
            } else {
                client
                    .delete(&format!("{base}/hostnames/{segment}"))
                    .await?
            };
            print_json(&out);
        }
        _ => return Err("hostnames add|rm|ls".into()),
    }
    Ok(())
}

async fn cmd_hostnames(args: &[String]) -> Result<(), String> {
    let sub = args
        .first()
        .map(String::as_str)
        .ok_or("add|rm|ls required")?;
    if arg(&args[1..], "--root").is_none() {
        return cmd_hostnames_plane(&args[1..], sub).await;
    }
    let root = root_of(&args[1..])?;
    let pos = positional(&args[1..]);
    let worker = pos.first().ok_or("worker required")?.clone();
    match sub {
        "add" | "rm" => {
            let host = pos.get(1).ok_or("hostname required")?.clone();
            let add = sub == "add";
            let rev = direct(&root, |l| {
                if add {
                    l.set_hostname(&worker, &host)
                } else {
                    l.remove_hostname(&worker, &host)
                }
            })?;
            println!("{rev}");
            Ok(())
        }
        "ls" => {
            let v = direct(&root, |l| {
                let st = l.status()?;
                let w = st
                    .workers
                    .into_iter()
                    .find(|w| w.name == worker || w.worker_id == worker)
                    .ok_or(LocalError::NotFound("worker"))?;
                Ok(serde_json::json!({"hostnames": w.hostnames}))
            })?;
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            Ok(())
        }
        _ => Err("hostnames add|rm|ls".into()),
    }
}

fn plane_secret_key(args: &[String]) -> Result<String, String> {
    let pos = positional(args);
    if pos.len() != 1 {
        return Err("exactly one secret KEY positional argument is required".into());
    }
    let key = &pos[0];
    of_local::plane::validate_binding_name(key)?;
    Ok(key.clone())
}

async fn cmd_secret_plane(args: &[String], sub: &str) -> Result<(), String> {
    let worker = plane_worker_name(args)?;
    let (client, cell, team) = plane_context(args).await?;
    let base = format!(
        "/api/v1/cells/{cell}/teams/{team}/workers/{}/secrets",
        of_local::plane::id_segment(&worker)?
    );
    match sub {
        "bulk" => return cmd_secret_bulk_plane(args, &client, &base).await,
        "put" => {
            let key = plane_secret_key(args)?;
            // Value on stdin only — never argv (shell history / ps).
            let mut value = String::new();
            std::io::stdin()
                .read_to_string(&mut value)
                .map_err(|e| e.to_string())?;
            let value = value.trim_end_matches(['\n', '\r']).to_string();
            if value.is_empty() {
                return Err("empty secret value on stdin".into());
            }
            let out = client
                .put(
                    &format!("{base}/{}", of_local::plane::id_segment(&key)?),
                    serde_json::json!({"value": value}),
                )
                .await?;
            print_json(&out);
        }
        "rm" => {
            let key = plane_secret_key(args)?;
            let out = client
                .delete(&format!("{base}/{}", of_local::plane::id_segment(&key)?))
                .await?;
            print_json(&out);
        }
        "ls" => {
            if !positional(args).is_empty() {
                return Err(
                    "of secret ls takes no positional arguments in control-plane mode".into(),
                );
            }
            print_json(&client.get(&base).await?);
        }
        _ => return Err("secret put|rm|ls|bulk".into()),
    }
    Ok(())
}

/// Read bulk input from a positional file path or stdin (`-` or absent),
/// then parse + validate every entry before any write happens. Input is
/// capped at 1 MiB while reading so a huge pipe is rejected rather than
/// truncated mid-secret.
fn parse_secret_bulk_input(
    args: &[String],
) -> Result<Vec<of_local::secret_bulk::BulkSecretEntry>, String> {
    let pos = positional(args);
    if pos.len() > 1 {
        return Err("secret bulk takes at most one input file positional".into());
    }
    let file = pos.first().map(String::as_str);
    let text = match file {
        Some(path) if path != "-" => {
            let meta = std::fs::metadata(path).map_err(|e| format!("cannot read '{path}': {e}"))?;
            if meta.len() as usize > of_local::secret_bulk::MAX_BULK_INPUT_BYTES {
                return Err("bulk input exceeds 1 MiB".into());
            }
            std::fs::read_to_string(path).map_err(|e| format!("cannot read '{path}': {e}"))?
        }
        _ => {
            let mut bytes: Vec<u8> = Vec::new();
            std::io::Read::by_ref(&mut std::io::stdin().lock())
                .take((of_local::secret_bulk::MAX_BULK_INPUT_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
                .map_err(|e| e.to_string())?;
            String::from_utf8(bytes).map_err(|_| "bulk input must be valid UTF-8".to_string())?
        }
    };
    of_local::secret_bulk::parse_bulk_secrets(
        &text,
        arg(args, "--format"),
        file.filter(|f| *f != "-"),
    )
}

/// `wrangler secret bulk` equivalent for the control plane: read a JSON
/// object (`{"NAME":"value"}`, `null` deletes) or dotenv text (`KEY=VALUE`,
/// no deletion) from a file or stdin, validate every entry BEFORE the first
/// write, then reuse the single-secret endpoints sequentially. The run is
/// not atomic: on the first failure it stops and reports which keys were
/// set, which were deleted, which key failed and which were never attempted;
/// re-running is safe because PUT is an upsert. Secret values are never
/// printed or embedded in error messages.
async fn cmd_secret_bulk_plane(
    args: &[String],
    client: &of_local::plane::PlaneClient,
    base: &str,
) -> Result<(), String> {
    let entries = parse_secret_bulk_input(args)?;
    let mut created: Vec<String> = Vec::new();
    let mut deleted: Vec<String> = Vec::new();
    let mut failure: Option<(String, String)> = None;
    for entry in &entries {
        let segment = of_local::plane::id_segment(&entry.key)?;
        let result = match &entry.value {
            Some(value) => client
                .put(
                    &format!("{base}/{segment}"),
                    serde_json::json!({"value": value}),
                )
                .await
                .map(|_| ()),
            None => client
                .delete(&format!("{base}/{segment}"))
                .await
                .map(|_| ()),
        };
        match result {
            Ok(()) => {
                if entry.value.is_some() {
                    created.push(entry.key.clone());
                } else {
                    deleted.push(entry.key.clone());
                }
            }
            Err(error) => {
                failure = Some((
                    entry.key.clone(),
                    of_local::secret_bulk::scrub_error_text(&error, entry.value.as_deref()),
                ));
                break;
            }
        }
    }
    let attempted = created.len() + deleted.len() + usize::from(failure.is_some());
    let skipped: Vec<String> = entries
        .iter()
        .skip(attempted)
        .map(|entry| entry.key.clone())
        .collect();
    let mut out = serde_json::json!({
        "created": created,
        "deleted": deleted,
        "skipped": skipped,
    });
    if let Some((key, error)) = &failure {
        out["failed"] = serde_json::json!({"key": key, "error": error});
    }
    print_json(&out);
    if failure.is_some() {
        return Err(
            "secret bulk stopped at the first failure; re-running is safe (put is an upsert)"
                .into(),
        );
    }
    Ok(())
}

async fn cmd_secret(args: &[String]) -> Result<(), String> {
    let sub = args
        .first()
        .map(String::as_str)
        .ok_or("put|rm|ls required")?;
    let rest = &args[1..];
    if arg(rest, "--root").is_none() {
        return cmd_secret_plane(rest, sub).await;
    }
    let root = root_of(rest)?;
    match sub {
        "put" => {
            let pos = positional(rest);
            let secret_ref = pos.first().ok_or("secret_ref required")?.clone();
            // Value on stdin only — never argv (shell history / ps).
            let mut value = String::new();
            std::io::stdin()
                .read_to_string(&mut value)
                .map_err(|e| e.to_string())?;
            let value = value.trim_end_matches(['\n', '\r']).to_string();
            if value.is_empty() {
                return Err("empty secret value on stdin".into());
            }
            direct(&root, |l| {
                let st = l.status()?;
                l.put_secret(&st.tenant_id, &secret_ref, &value).map(|_| ())
            })?;
            eprintln!("secret stored");
            Ok(())
        }
        "rm" => {
            let pos = positional(rest);
            let secret_ref = pos.first().ok_or("secret_ref required")?.clone();
            direct(&root, |l| {
                let st = l.status()?;
                l.delete_secret(&st.tenant_id, &secret_ref)
            })?;
            println!("removed");
            Ok(())
        }
        "ls" => {
            let v = direct(&root, |l| {
                Ok(serde_json::json!({"secretRefs": l.status()?.secret_refs}))
            })?;
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            Ok(())
        }
        _ => Err("secret put|rm|ls".into()),
    }
}

/// P3c-2: `of do-snapshot|do-migrate` — standalone admin triggers
/// for the DO placement/snapshot/migration control endpoints on the
/// of-host loopback control listener (same trust model as cron:
/// loopback-only listener; idempotency header mirrors the body's
/// identity so a replay can never re-drive a fence).
/// Pure request builder for `of do-failover-fence`: returns
/// `(json body, x-of-do-migrate-key, path)`.
fn build_failover_fence_request(
    tenant: &str,
    worker: &str,
    class: &str,
    expect_epoch: &str,
    reserved_for: &str,
) -> Result<(String, String, &'static str), String> {
    let ee: u64 = expect_epoch
        .parse()
        .map_err(|_| "--expect-epoch must be u64")?;
    let rf = reserved_for;
    if rf.is_empty()
        || rf.len() > 64
        || !rf
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("--reserved-for must be a holder id (alnum/-/_, <=64)".into());
    }
    Ok((
        serde_json::json!({
            "tenantId": tenant, "workerId": worker, "uniqueKey": class,
            "expectEpoch": ee, "reservedFor": rf,
        })
        .to_string(),
        format!("{tenant}:{worker}:{class}:{ee}"),
        "/v1/do/failover-fence",
    ))
}

fn cmd_do_admin(args: &[String], op: &str) -> Result<(), String> {
    use std::io::{Read, Write};
    let root_s = arg(args, "--root").ok_or("--root required")?;
    let root = std::path::Path::new(root_s);
    let worker = arg(args, "--worker").ok_or("--worker required")?;
    let class = arg(args, "--class").ok_or("--class <uniqueKey> required")?;
    let tenant = arg(args, "--tenant").unwrap_or("local");
    if class.len() != 64 || !class.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("--class must be the class uniqueKey (64-hex)".into());
    }
    // The admin endpoint resolves the class dir from the host's
    // trusted desired view — it needs the REAL workerId, not the
    // display name. Accept either (same convention as `versions`).
    let worker = direct(root, |l| l.resolve_worker_id(&worker))?;
    // controlListen from config/of-host.toml (minimal line parse —
    // same convention serve.rs::host_control_base reads).
    let text = std::fs::read_to_string(root.join("config").join("of-host.toml"))
        .map_err(|e| format!("read of-host.toml: {e}"))?;
    let mut base: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("controlListen") {
            let v = rest
                .trim_start_matches([' ', '='])
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"');
            if !v.is_empty() {
                base = Some(v.to_string());
            }
        }
    }
    let base = base.ok_or("of-host.toml has no controlListen")?;
    let (body, key, path) = if op == "failover-fence" {
        let ee = arg(args, "--expect-epoch").ok_or("--expect-epoch required")?;
        let rf = arg(args, "--reserved-for").ok_or("--reserved-for <holderId> required")?;
        build_failover_fence_request(tenant, &worker, class, ee, rf)?
    } else if op == "migrate" {
        let te = arg(args, "--target-epoch").ok_or("--target-epoch required")?;
        let te: u64 = te.parse().map_err(|_| "--target-epoch must be u64")?;
        (
            format!(
                "{{\"tenantId\":\"{tenant}\",\"workerId\":\"{worker}\",\"uniqueKey\":\"{class}\",\"targetEpoch\":{te}}}"
            ),
            format!("{tenant}:{worker}:{class}:{te}"),
            "/v1/do/migrate",
        )
    } else {
        (
            format!(
                "{{\"tenantId\":\"{tenant}\",\"workerId\":\"{worker}\",\"uniqueKey\":\"{class}\"}}"
            ),
            String::new(),
            "/v1/do/snapshot",
        )
    };
    let mut stream = std::net::TcpStream::connect(&base).map_err(|e| format!("connect: {e}"))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(90)))
        .map_err(|e| e.to_string())?;
    let req = format!(
        "POST {path} HTTP/1.0\r\nhost: {base}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nx-of-do-migrate-key: {key}\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf);
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body_out = text.split("\r\n\r\n").nth(1).unwrap_or("");
    println!("{}", sanitize_terminal_text(body_out));
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!(
            "do-{op} status {status}: {}",
            sanitize_terminal_text(body_out)
        ))
    }
}

async fn cmd_queue_http(args: &[String], pos: &[String]) -> Result<(), String> {
    let action = pos.first().map(String::as_str).unwrap_or("");
    validate_queue_action_arity(pos, action)?;
    let options = queue_option_args(args);
    validate_queue_action_options(options, pos, action)?;
    let queue_pos = if action == "consumer" { 3 } else { 1 };
    let (endpoint, body, kind, idempotent) = match action {
        "consumer" => {
            let enabled = pos.get(2).expect("arity checked") == "add";
            let plane_retries = num_flag::<u32>(options, "--max-retries")?;
            let wrangler_retries = num_flag::<u32>(options, "--message-retries")?;
            if plane_retries.is_some() && wrangler_retries.is_some() {
                return Err("use either --max-retries or --message-retries, not both".into());
            }
            let max_retries = plane_retries.or(wrangler_retries).unwrap_or(3);
            if max_retries > QUEUE_MAX_RETRIES {
                return Err("--max-retries/--message-retries must be 0-100".into());
            }
            let dead_letter_queue = arg(options, "--dead-letter-queue");
            if let Some(name) = dead_letter_queue {
                of_local::plane::valid_plane_id("dead-letter queue name", name)?;
            }
            (
                "consumer/http",
                serde_json::json!({
                    "enabled": enabled,
                    "max_retries": max_retries,
                    "dead_letter_queue": dead_letter_queue,
                }),
                "QUEUE_HTTP_CONFIG",
                // HTTP consumer configuration is desired-state assignment:
                // replaying the same body converges to the same catalog/cell
                // state, including the on-conflict DLQ catalog row.
                true,
            )
        }
        "pull" => {
            let batch_size = num_flag::<u32>(options, "--batch-size")?.unwrap_or(5);
            if batch_size == 0 || batch_size > QUEUE_MAX_BATCH_SIZE {
                return Err("--batch-size must be 1-100".into());
            }
            let visibility_timeout_ms =
                num_flag::<u64>(options, "--visibility-timeout-ms")?.unwrap_or(30_000);
            if visibility_timeout_ms == 0 || visibility_timeout_ms > QUEUE_MAX_VISIBILITY_TIMEOUT_MS
            {
                return Err("--visibility-timeout-ms must be 1-43200000".into());
            }
            (
                "messages/pull",
                serde_json::json!({
                    "batch_size": batch_size,
                    "visibility_timeout_ms": visibility_timeout_ms,
                }),
                "QUEUE_PULL",
                false,
            )
        }
        "ack" => (
            "messages/ack",
            queue_ack_payload(options)?,
            "QUEUE_ACK",
            false,
        ),
        _ => unreachable!("queue arity validation rejects unknown HTTP actions"),
    };
    let (client, cell, team) = plane_context(options).await?;
    let base = format!("/api/v1/cells/{cell}/queues");
    let id = queue_resource_id(
        &client,
        &base,
        &team,
        pos.get(queue_pos).expect("arity checked"),
    )
    .await?;
    let segment = of_local::plane::id_segment(&id)?;
    let submitted = submit_queue_op(
        &client,
        &format!("{base}/{segment}/{endpoint}"),
        body,
        kind,
        idempotent,
    )
    .await?;
    print_json(
        &wait_submitted_queue_op(&client, &cell, &submitted, cell_op_wait_ms(options)?, kind)
            .await?,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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

        let nested =
            validate_subcommand_tokens(&argv(&["queues", "consumer", "htp", "add", "queue"]))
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
        assert!(
            validate_subcommand_tokens(&argv(&["kv", "--json=true", "namspace", "list"])).is_ok()
        );
        assert!(validate_subcommand_tokens(&argv(&[
            "kv",
            "--profile",
            "--json",
            "namspace",
            "list",
        ]))
        .is_ok());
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

    #[test]
    fn plane_token_file_accepts_valid_owner_only_file() {
        let root = of_securefs::ShortRoot::new("of1137tok").unwrap();
        let path = root.path().join("plane-token");
        let token = "a".repeat(32);
        of_securefs::atomic_write(&path, format!("{token}\n").as_bytes(), 0o600).unwrap();
        assert_eq!(
            read_plane_token_file(path.to_str().unwrap()).unwrap(),
            token
        );
    }

    #[test]
    fn plane_token_file_rejects_symlink_leaf() {
        let root = of_securefs::ShortRoot::new("of1137sym").unwrap();
        let target = root.path().join("target");
        let token = "a".repeat(32);
        of_securefs::atomic_write(&target, token.as_bytes(), 0o600).unwrap();
        let link = root.path().join("plane-token-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = read_plane_token_file(link.to_str().unwrap()).unwrap_err();
        assert!(err.contains("token file"), "{err}");
    }

    #[test]
    fn plane_token_file_rejects_non_regular_file() {
        let root = of_securefs::ShortRoot::new("of1137dir").unwrap();
        let err = read_plane_token_file(root.path().to_str().unwrap()).unwrap_err();
        assert_eq!(err, "token file must be a regular file");
    }

    #[test]
    fn container_source_connect_body_shape_and_validation() {
        let body = container_source_connect_body(&argv(&[
            "source",
            "connect",
            "web",
            "--installation",
            "123456789",
            "--repo",
            "OpenFlare-Test/app-source",
            "--branch",
            "main",
            "--root",
            "apps/web",
            "--dockerfile",
            "apps/web/Dockerfile",
            "--target",
            "production",
            "--build-arg",
            "NODE_ENV=production",
            "--build-arg=PUBLIC_HINT=yes",
        ]))
        .unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "installationId": "123456789",
                "repository": "OpenFlare-Test/app-source",
                "branch": "main",
                "rootDirectory": "apps/web",
                "dockerfilePath": "apps/web/Dockerfile",
                "buildTarget": "production",
                "buildArgs": {
                    "NODE_ENV": "production",
                    "PUBLIC_HINT": "yes",
                },
            })
        );

        let minimal = container_source_connect_body(&argv(&[
            "source",
            "connect",
            "web",
            "--installation",
            "123456789",
            "--repo",
            "OpenFlare-Test/app-source",
            "--branch",
            "release/2026-12",
        ]))
        .unwrap();
        assert_eq!(
            minimal,
            serde_json::json!({
                "installationId": "123456789",
                "repository": "OpenFlare-Test/app-source",
                "branch": "release/2026-12",
            })
        );

        for (args, needle) in [
            (
                argv(&[
                    "source", "connect", "web", "--repo", "o/r", "--branch", "main",
                ]),
                "--installation",
            ),
            (
                argv(&[
                    "source",
                    "connect",
                    "web",
                    "--installation",
                    "abc",
                    "--repo",
                    "o/r",
                    "--branch",
                    "main",
                ]),
                "numeric",
            ),
            (
                argv(&[
                    "source",
                    "connect",
                    "web",
                    "--installation",
                    "1",
                    "--repo",
                    "owner/repo/extra",
                    "--branch",
                    "main",
                ]),
                "owner/name",
            ),
            (
                argv(&[
                    "source",
                    "connect",
                    "web",
                    "--installation",
                    "1",
                    "--repo",
                    "owner/repo",
                    "--branch",
                    "bad..branch",
                ]),
                "branch",
            ),
            (
                argv(&[
                    "source",
                    "connect",
                    "web",
                    "--installation",
                    "1",
                    "--repo",
                    "owner/repo",
                    "--branch",
                    "main",
                    "--root",
                    "../outside",
                ]),
                "--root",
            ),
            (
                argv(&[
                    "source",
                    "connect",
                    "web",
                    "--installation",
                    "1",
                    "--repo",
                    "owner/repo",
                    "--branch",
                    "main",
                    "--build-arg",
                    "1BAD=x",
                ]),
                "[A-Za-z_]",
            ),
        ] {
            let err = container_source_connect_body(&args).unwrap_err();
            assert!(err.contains(needle), "{err} does not contain {needle}");
        }

        let duplicate = container_source_connect_body(&argv(&[
            "source",
            "connect",
            "web",
            "--installation",
            "1",
            "--repo",
            "owner/repo",
            "--branch",
            "main",
            "--build-arg",
            "A=one",
            "--build-arg",
            "A=two",
        ]))
        .unwrap_err();
        assert!(
            duplicate.contains("duplicate --build-arg key"),
            "{duplicate}"
        );
    }

    #[test]
    fn container_source_connect_rejects_option_like_and_malformed_branches() {
        let connect = |branch: &str| {
            container_source_connect_body(&argv(&[
                "source",
                "connect",
                "web",
                "--installation",
                "1",
                "--repo",
                "owner/repo",
                "--branch",
                branch,
            ]))
        };

        // A branch beginning with '-' is read as a Git option by any
        // downstream command that does not put the value after '--'. The
        // body builder must fail before the request is sent, so no binding
        // is created, replaced or looked up for these values.
        for branch in [
            "-main",
            "--upload-pack=evil",
            "-",
            "release/topic.",
            "feature/.hidden",
            "feature/topic.lock",
            "feature/topic.lock/sub",
            "feature/topic@{1}",
        ] {
            let err = connect(branch).expect_err(branch);
            assert!(err.contains("--branch"), "{branch}: {err}");
        }

        for branch in [
            "main",
            "release/2026-12",
            "feature/login",
            "refs/heads/main",
            "v1.0",
            "a-",
        ] {
            let body = connect(branch).unwrap_or_else(|err| panic!("{branch}: {err}"));
            assert_eq!(
                body.get("branch").and_then(serde_json::Value::as_str),
                Some(branch)
            );
        }
    }

    #[test]
    fn container_source_error_mapping_is_actionable() {
        let err = map_container_source_error(
            "plane API HTTP 403 [OF_GIT_INSTALLATION_NOT_OWNED]: GitHub installation is not owned by this team".to_string(),
            "connect",
        );
        assert!(
            err.contains("cannot connect the app's GitHub source"),
            "{err}"
        );
        assert!(err.contains("owned by another team"), "{err}");
        assert!(err.contains("choose an installation"), "{err}");
        let collision = map_container_source_error(
            "plane API HTTP 400 [OF_BUILD_ARG_SECRET_COLLISION]: Build argument TOKEN collides"
                .to_string(),
            "connect",
        );
        assert!(collision.contains("sealed build secret"), "{collision}");
        let unknown = "plane API HTTP 404 [OF_GIT_BINDING_NOT_FOUND]: missing".to_string();
        assert_eq!(map_container_source_error(unknown.clone(), "show"), unknown);
    }

    #[test]
    fn container_builds_project_build_deployments_and_honor_limit() {
        let deployments = serde_json::json!({
            "deployments": [
                {
                    "deploymentId": "dep-new",
                    "active": true,
                    "createdAt": "2026-12-10T03:00:00.000Z",
                    "status": "ACTIVE",
                    "imageDigest": "sha256:new",
                    "build": {
                        "buildId": "bld_aaaaaaaaaaaaaaaaaaaaaaaa",
                        "status": "SUCCEEDED",
                        "sourceKind": "github",
                        "sourceRef": "sha256:ref",
                        "sourceCommit": "0123456789abcdef0123456789abcdef01234567",
                    },
                },
                {
                    "deploymentId": "dep-old",
                    "active": false,
                    "createdAt": "2026-12-09T03:00:00.000Z",
                    "status": "ACTIVE",
                    "imageDigest": "sha256:old",
                    "build": null,
                },
            ],
        });
        let builds = container_builds(&deployments, None);
        assert_eq!(builds.len(), 1);
        assert_eq!(
            builds[0]["buildId"].as_str(),
            Some("bld_aaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(builds[0]["deploymentId"].as_str(), Some("dep-new"));
        assert_eq!(builds[0]["status"].as_str(), Some("SUCCEEDED"));
        assert_eq!(builds[0]["active"].as_bool(), Some(true));
        assert_eq!(builds[0]["sourceKind"].as_str(), Some("github"));
        assert_eq!(builds[0]["sourceCommit"].as_str().map(str::len), Some(40));
        assert_eq!(
            builds[0]["createdAt"].as_str(),
            Some("2026-12-10T03:00:00.000Z")
        );
        assert_eq!(builds[0]["imageDigest"].as_str(), Some("sha256:new"));
        assert_eq!(
            container_builds(&deployments, Some(0)).len(),
            0,
            "an explicit limit truncates after filtering"
        );
    }

    #[test]
    fn container_build_lookup_and_terminal_statuses_are_build_specific() {
        let deployments = serde_json::json!({
            "deployments": [
                {
                    "deploymentId": "dep-image",
                    "status": "ACTIVE",
                    "build": null,
                },
                {
                    "deploymentId": "dep-building",
                    "status": "BUILDING",
                    "build": {"buildId": "bld_b", "status": "BUILDING"},
                },
                {
                    "deploymentId": "dep-failed",
                    "status": "FAILED",
                    "build": {"buildId": "bld_f", "status": "FAILED"},
                },
            ],
        });
        assert_eq!(
            container_build_status(container_build_deployment(&deployments, "bld_b").unwrap()),
            Some("BUILDING")
        );
        assert_eq!(
            container_build_status(container_build_deployment(&deployments, "bld_f").unwrap()),
            Some("FAILED")
        );
        assert!(container_build_deployment(&deployments, "missing").is_none());
        for status in ["SUCCEEDED", "ACTIVE", "FAILED", "CANCELED", "SUPERSEDED"] {
            assert!(container_build_status_is_terminal(status), "{status}");
        }
        for status in ["QUEUED", "PREPARING", "BUILDING", "PUSHING"] {
            assert!(!container_build_status_is_terminal(status), "{status}");
        }
        assert!(valid_container_build_id("bld_aaaaaaaaaaaaaaaaaaaaaaaa"));
        assert!(!valid_container_build_id(""));
        assert!(!valid_container_build_id("bld/other"));
    }

    #[test]
    fn build_log_control_characters_are_escaped() {
        for value in (0u32..=0x1f).chain(0x7f..=0x9f) {
            let ch = char::from_u32(value).unwrap();
            let raw = format!("before{ch}after");
            let safe = escape_build_log_control_chars(&raw);
            if matches!(ch, '\n' | '\t') {
                assert_eq!(safe, raw);
            } else {
                assert!(!safe.contains(ch), "U+{value:04X} was not escaped");
            }
        }
        assert_eq!(
            escape_build_log_control_chars("red: \u{1b}[31mhidden\u{1b}[0m"),
            "red: \\u{1b}[31mhidden\\u{1b}[0m"
        );
        assert_eq!(
            escape_build_log_control_chars("line one\rline two\n\tindent"),
            "line one\\rline two\n\tindent"
        );
    }

    #[test]
    fn container_build_errors_are_actionable() {
        let disabled = map_container_build_error(
            "plane API HTTP 409 [OF_IMAGE_BUILDS_DISABLED]: Image builds are disabled".into(),
            "list image builds for the app",
        );
        assert!(disabled.contains("cannot list image builds"), "{disabled}");
        assert!(disabled.contains("image builds are disabled"), "{disabled}");
        let missing = map_container_build_error(
            "plane API HTTP 404 [OF_CONTAINER_NOT_FOUND]: Container not found".into(),
            "read the image build log",
        );
        assert!(missing.contains("of containers list"), "{missing}");
        let no_build = map_container_build_error(
            "plane API HTTP 404 [OF_BUILD_NOT_FOUND]: missing".into(),
            "read the image build log",
        );
        assert!(no_build.contains("no linked image build"), "{no_build}");
        let unknown = "plane API HTTP 500 [E2E]: boom".to_string();
        assert_eq!(
            map_container_build_error(unknown.clone(), "list image builds for the app"),
            unknown
        );
    }

    #[test]
    fn container_build_stage_order_is_attempt_then_time_then_stage() {
        let stages = serde_json::json!([
            {"attempt": 2, "stage": "prepare", "createdAt": "2026-12-10T03:00:00.000Z"},
            {"attempt": 1, "stage": "push", "createdAt": "2026-12-10T02:00:02.000Z"},
            {"attempt": 1, "stage": "build", "createdAt": "2026-12-10T02:00:01.000Z"},
            {"attempt": 1, "stage": "prepare", "createdAt": "2026-12-10T02:00:00.000Z"},
        ]);
        let mut rows: Vec<&serde_json::Value> = stages.as_array().unwrap().iter().collect();
        rows.sort_by_key(|stage| container_build_stage_sort_key(stage));
        let order: Vec<(u64, String)> = rows
            .iter()
            .map(|stage| container_build_stage_fields(stage).unwrap())
            .map(|(attempt, stage)| (attempt as u64, stage))
            .collect();
        assert_eq!(
            order,
            vec![
                (1, "prepare".to_string()),
                (1, "build".to_string()),
                (1, "push".to_string()),
                (2, "prepare".to_string()),
            ]
        );
    }

    const MOCK_CLI_AUTH_TOKEN: &str = "ofk_test_token_0123456789abcdef0123456789";

    #[derive(Clone)]
    struct MockPlaneResponse {
        status: axum::http::StatusCode,
        body: serde_json::Value,
        headers: Vec<(axum::http::HeaderName, String)>,
    }

    impl MockPlaneResponse {
        fn with_header(mut self, name: axum::http::HeaderName, value: &str) -> Self {
            self.headers.push((name, value.to_string()));
            self
        }

        fn into_axum_response(self) -> axum::response::Response {
            use axum::response::IntoResponse;
            let mut response = (self.status, axum::Json(self.body)).into_response();
            for (name, value) in self.headers {
                response
                    .headers_mut()
                    .insert(name, axum::http::HeaderValue::from_str(&value).unwrap());
            }
            response
        }
    }

    fn mock_json_response(
        status: axum::http::StatusCode,
        body: serde_json::Value,
    ) -> MockPlaneResponse {
        MockPlaneResponse {
            status,
            body,
            headers: Vec::new(),
        }
    }

    fn mock_registration_success(expires_in_seconds: u64) -> MockPlaneResponse {
        use base64::Engine;
        let rand = ring::rand::SystemRandom::new();
        let mut raw = [0u8; 16];
        ring::rand::SecureRandom::fill(&rand, &mut raw).unwrap();
        let id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        mock_json_response(
            axum::http::StatusCode::OK,
            serde_json::json!({
                "data": {
                    "id": id,
                    "expiresInSeconds": expires_in_seconds,
                }
            }),
        )
    }

    fn mock_exchange_success() -> MockPlaneResponse {
        mock_json_response(
            axum::http::StatusCode::OK,
            serde_json::json!({
                "data": {
                    "token": MOCK_CLI_AUTH_TOKEN,
                    "expiresAt": "2027-01-01T00:00:00Z",
                }
            }),
        )
    }

    #[derive(Clone)]
    struct CompletedRegistration {
        body: serde_json::Value,
        id: String,
    }

    #[derive(Clone)]
    struct MockBrowserPlaneState {
        registration_attempts: std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
        registration_attempt_times: std::sync::Arc<std::sync::Mutex<Vec<std::time::Instant>>>,
        completed_registrations: std::sync::Arc<std::sync::Mutex<Vec<CompletedRegistration>>>,
        exchanges: std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
        registration_responses:
            std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<MockPlaneResponse>>>,
        exchange_response: MockPlaneResponse,
    }

    struct MockBrowserPlane {
        plane_url: String,
        state: MockBrowserPlaneState,
        server: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockBrowserPlane {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    async fn mock_browser_plane_register(
        axum::extract::State(state): axum::extract::State<MockBrowserPlaneState>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> axum::response::Response {
        state
            .registration_attempts
            .lock()
            .unwrap()
            .push(body.clone());
        state
            .registration_attempt_times
            .lock()
            .unwrap()
            .push(std::time::Instant::now());
        let response = state
            .registration_responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| mock_registration_success(300));
        if response.status.is_success() {
            let id = response.body["data"]["id"].as_str().unwrap().to_string();
            state
                .completed_registrations
                .lock()
                .unwrap()
                .push(CompletedRegistration { body, id });
        }
        response.into_axum_response()
    }

    async fn mock_browser_plane_exchange(
        axum::extract::State(state): axum::extract::State<MockBrowserPlaneState>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> axum::response::Response {
        state.exchanges.lock().unwrap().push(body);
        state.exchange_response.clone().into_axum_response()
    }

    async fn mock_browser_plane(
        registration_responses: Vec<MockPlaneResponse>,
        exchange_response: MockPlaneResponse,
    ) -> MockBrowserPlane {
        let state = MockBrowserPlaneState {
            registration_attempts: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            registration_attempt_times: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            completed_registrations: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            exchanges: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            registration_responses: std::sync::Arc::new(std::sync::Mutex::new(
                registration_responses.into_iter().collect(),
            )),
            exchange_response,
        };
        let app = axum::Router::new()
            .route(
                "/api/v1/cli-auth/requests",
                axum::routing::post(mock_browser_plane_register),
            )
            .route(
                "/api/v1/cli-auth/exchange",
                axum::routing::post(mock_browser_plane_exchange),
            )
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        MockBrowserPlane {
            plane_url: format!("http://{addr}"),
            state,
            server,
        }
    }

    fn assert_base64url(value: &str, len: usize) {
        assert_eq!(value.len(), len);
        assert!(
            value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
            "not base64url: {value}"
        );
    }

    fn assert_mock_auth_url(auth_url: &reqwest::Url, expected_id: &str) -> String {
        assert_eq!(auth_url.path(), "/cli-auth");
        assert!(auth_url.fragment().is_none());
        let mut keys: Vec<String> = auth_url
            .query_pairs()
            .map(|(key, _)| key.into_owned())
            .collect();
        keys.sort();
        assert_eq!(keys, ["id", "state"]);
        let query: std::collections::HashMap<_, _> = auth_url.query_pairs().into_owned().collect();
        assert_eq!(query["id"], expected_id);
        assert_base64url(&query["state"], 32);
        query["state"].clone()
    }

    async fn send_browser_callback(port: u16, state: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut socket = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let request = format!(
            "GET /callback?state={state}&code=one-time-code HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n\r\n"
        );
        socket.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        socket.read_to_end(&mut response).await.unwrap();
        String::from_utf8_lossy(&response).into_owned()
    }

    async fn send_raw_request(port: u16, request: &[u8]) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut socket = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        socket.write_all(request).await.unwrap();
        let mut response = Vec::new();
        socket.read_to_end(&mut response).await.unwrap();
        String::from_utf8_lossy(&response).into_owned()
    }

    /// Drive the real browser-login state machine: capture the console URL
    /// instead of opening a browser, then run `callback` with the registered
    /// loopback port and the real callback state.
    async fn drive_mock_browser_login<C, Fut, R>(
        plane_url: &str,
        state: MockBrowserPlaneState,
        callback: C,
    ) -> (Result<String, String>, reqwest::Url, R)
    where
        C: FnOnce(u16, String) -> Fut,
        Fut: std::future::Future<Output = R>,
    {
        let args = argv(&["--console-url", plane_url]);
        let (auth_tx, mut auth_rx) = tokio::sync::mpsc::unbounded_channel();
        let completed = state.completed_registrations.clone();
        let opener_completed = completed.clone();
        let login = browser_login_with_opener(&args, plane_url, move |url| {
            assert_eq!(
                opener_completed.lock().unwrap().len(),
                1,
                "opener ran before the registration completed"
            );
            auth_tx.send(url.clone()).unwrap();
        });
        let callback = async move {
            let auth_url = auth_rx.recv().await.unwrap();
            let (port, expected_id) = {
                let registrations = completed.lock().unwrap();
                let registration = registrations.last().unwrap();
                (
                    registration.body["port"].as_u64().unwrap() as u16,
                    registration.id.clone(),
                )
            };
            let callback_state = assert_mock_auth_url(&auth_url, &expected_id);
            let result = callback(port, callback_state).await;
            (auth_url, result)
        };
        let (login_result, (auth_url, result)) =
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(login, callback)
            })
            .await
            .expect("browser-login mock plane test timed out");
        (login_result, auth_url, result)
    }

    /// Drive the real browser-login state machine: capture the console URL
    /// instead of opening a browser, then complete the loopback callback on
    /// the port present in the successful registration body.
    async fn complete_mock_browser_login(
        plane_url: &str,
        state: MockBrowserPlaneState,
    ) -> (Result<String, String>, reqwest::Url) {
        let (login_result, auth_url, ()) =
            drive_mock_browser_login(plane_url, state, |port, callback_state| async move {
                let wrong_state = send_browser_callback(port, "wrong-state").await;
                assert!(
                    wrong_state.contains("Sign-in not completed"),
                    "forged state was not rejected: {wrong_state}"
                );
                let response = send_browser_callback(port, &callback_state).await;
                assert!(response.contains("200 OK"), "{response}");
            })
            .await;
        (login_result, auth_url)
    }

    fn assert_exchange_matches_registration(
        registration: &serde_json::Value,
        exchange: &serde_json::Value,
    ) {
        use base64::Engine;
        use sha2::{Digest, Sha256};

        assert_eq!(exchange["code"].as_str(), Some("one-time-code"));
        let verifier = exchange["verifier"].as_str().unwrap();
        assert_base64url(verifier, 64);
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(Sha256::digest(verifier.as_bytes()));
        assert_eq!(registration["challenge"].as_str(), Some(challenge.as_str()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn browser_login_registers_request_before_opening_console() {
        let plane = mock_browser_plane(Vec::new(), mock_exchange_success()).await;
        let state = plane.state.clone();
        let (login_result, auth_url) =
            complete_mock_browser_login(&plane.plane_url, state.clone()).await;
        let token = login_result.unwrap();
        assert_eq!(token, MOCK_CLI_AUTH_TOKEN);
        let registrations = state.completed_registrations.lock().unwrap();
        assert_eq!(registrations.len(), 1);
        assert_mock_auth_url(&auth_url, &registrations[0].id);
        let registration = &registrations[0].body;
        let mut keys: Vec<&str> = registration
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort();
        assert_eq!(keys, ["challenge", "label", "port"]);
        assert_base64url(registration["challenge"].as_str().unwrap(), 43);
        let port = registration["port"].as_u64().unwrap();
        assert!((1024..=65535).contains(&port), "registered port {port}");
        let label = registration["label"].as_str().unwrap();
        assert!(label.starts_with("of on "), "{label}");
        assert!(label.chars().count() <= 80);

        let exchanges = state.exchanges.lock().unwrap();
        assert_eq!(exchanges.len(), 1);
        assert_exchange_matches_registration(registration, &exchanges[0]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn browser_login_retries_duplicate_registration_with_fresh_challenge() {
        let duplicate = mock_json_response(
            axum::http::StatusCode::CONFLICT,
            serde_json::json!({
                "data": null,
                "error": {
                    "code": "OF_CLI_AUTH_REQUEST_EXISTS",
                    "message": "This login request was already registered.",
                }
            }),
        );
        let plane = mock_browser_plane(vec![duplicate], mock_exchange_success()).await;
        let state = plane.state.clone();
        let (login_result, _) = complete_mock_browser_login(&plane.plane_url, state.clone()).await;
        login_result.unwrap();

        let attempts = state.registration_attempts.lock().unwrap();
        assert_eq!(attempts.len(), 2);
        assert_ne!(
            attempts[0]["challenge"].as_str(),
            attempts[1]["challenge"].as_str(),
            "a duplicate registration must be retried with a fresh PKCE challenge"
        );
        assert_eq!(
            attempts[0]["port"].as_u64(),
            attempts[1]["port"].as_u64(),
            "the retry keeps the same loopback listener"
        );
        let exchanges = state.exchanges.lock().unwrap();
        assert_eq!(exchanges.len(), 1);
        assert_exchange_matches_registration(&attempts[1], &exchanges[0]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn browser_login_honors_registration_retry_after() {
        let limited = mock_json_response(
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            serde_json::json!({
                "data": null,
                "error": {
                    "code": "OF_CLI_AUTH_RATE_LIMITED",
                    "message": "Too many login requests; try again later",
                }
            }),
        )
        .with_header(axum::http::header::RETRY_AFTER, "1");
        let plane = mock_browser_plane(vec![limited], mock_exchange_success()).await;
        let state = plane.state.clone();
        let (login_result, _) = complete_mock_browser_login(&plane.plane_url, state.clone()).await;
        login_result.unwrap();
        let attempt_times = state.registration_attempt_times.lock().unwrap();
        assert_eq!(attempt_times.len(), 2);
        assert!(
            attempt_times[1].duration_since(attempt_times[0]) >= std::time::Duration::from_secs(1),
            "Retry-After was not honored"
        );
        drop(attempt_times);

        let attempts = state.registration_attempts.lock().unwrap();
        assert_eq!(attempts.len(), 2);
        assert_eq!(
            attempts[0]["challenge"].as_str(),
            attempts[1]["challenge"].as_str(),
            "a rate-limited registration is retried, not replaced"
        );
        let exchanges = state.exchanges.lock().unwrap();
        assert_eq!(exchanges.len(), 1);
        assert_exchange_matches_registration(&attempts[1], &exchanges[0]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn browser_login_stops_when_registered_request_expires() {
        let plane =
            mock_browser_plane(vec![mock_registration_success(1)], mock_exchange_success()).await;
        let args = argv(&["--console-url", &plane.plane_url]);
        let login = browser_login_with_opener(&args, &plane.plane_url, |_| {});
        let err = tokio::time::timeout(std::time::Duration::from_secs(4), login)
            .await
            .expect("browser-login expiry test timed out")
            .unwrap_err();
        assert!(err.contains("login request expires"), "{err}");
        assert!(err.contains("run `of login` again"), "{err}");
        assert!(plane.state.exchanges.lock().unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn browser_login_completes_split_callback_request() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let plane = mock_browser_plane(Vec::new(), mock_exchange_success()).await;
        let state = plane.state.clone();
        let (login_result, _, ()) =
            drive_mock_browser_login(&plane.plane_url, state, |port, callback_state| async move {
                let request = format!(
                    "GET /callback?state={callback_state}&code=one-time-code HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n\r\n"
                );
                let mut socket = tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .unwrap();
                for chunk in request.as_bytes().chunks(16) {
                    socket.write_all(chunk).await.unwrap();
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                let mut response = Vec::new();
                socket.read_to_end(&mut response).await.unwrap();
                let response = String::from_utf8_lossy(&response);
                assert!(response.contains("200 OK"), "{response}");
            })
            .await;
        assert_eq!(login_result.unwrap(), MOCK_CLI_AUTH_TOKEN);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn browser_login_rejects_oversized_callback_request_head() {
        let plane = mock_browser_plane(Vec::new(), mock_exchange_success()).await;
        let state = plane.state.clone();
        let (login_result, _, ()) =
            drive_mock_browser_login(&plane.plane_url, state, |port, callback_state| async move {
                let mut request = format!(
                    "GET /callback?state={callback_state}&code=one-time-code HTTP/1.1\r\nhost: 127.0.0.1\r\nx-pad: "
                );
                while request.len() <= 8192 {
                    request.push_str("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
                }
                request.push_str("\r\n\r\n");
                let response = send_raw_request(port, request.as_bytes()).await;
                assert!(
                    response.starts_with("HTTP/1.1 400 Bad Request"),
                    "oversized request head was not rejected: {response}"
                );
                let response = send_browser_callback(port, &callback_state).await;
                assert!(response.contains("200 OK"), "{response}");
            })
            .await;
        assert_eq!(login_result.unwrap(), MOCK_CLI_AUTH_TOKEN);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn browser_login_rejects_malformed_callback_request() {
        let plane = mock_browser_plane(Vec::new(), mock_exchange_success()).await;
        let state = plane.state.clone();
        let (login_result, _, ()) =
            drive_mock_browser_login(&plane.plane_url, state, |port, callback_state| async move {
                let response = send_raw_request(port, b"GARBAGE\r\n\r\n").await;
                assert!(
                    response.starts_with("HTTP/1.1 400 Bad Request"),
                    "malformed request was not rejected: {response}"
                );
                let response = send_browser_callback(port, &callback_state).await;
                assert!(response.contains("200 OK"), "{response}");
            })
            .await;
        assert_eq!(login_result.unwrap(), MOCK_CLI_AUTH_TOKEN);
    }

    struct RedirectTarget {
        location: String,
        hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        server: tokio::task::JoinHandle<()>,
    }

    impl Drop for RedirectTarget {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    async fn redirect_target() -> RedirectTarget {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_hits = hits.clone();
        let server = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                server_hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 8192];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
                    )
                    .await;
            }
        });
        RedirectTarget {
            location: format!("http://{addr}/redirected"),
            hits,
            server,
        }
    }

    struct RedirectRig {
        plane_url: String,
        target_hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        _target: RedirectTarget,
        server: tokio::task::JoinHandle<()>,
    }

    impl Drop for RedirectRig {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    async fn redirect_any(
        axum::extract::State((status, location)): axum::extract::State<(
            axum::http::StatusCode,
            String,
        )>,
    ) -> axum::response::Response {
        use axum::response::IntoResponse;
        let mut response = status.into_response();
        response.headers_mut().insert(
            axum::http::header::LOCATION,
            axum::http::HeaderValue::from_str(&location).unwrap(),
        );
        response
    }

    async fn redirect_rig(status: axum::http::StatusCode) -> RedirectRig {
        let target = redirect_target().await;
        let app = axum::Router::new()
            .fallback(redirect_any)
            .with_state((status, target.location.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        RedirectRig {
            plane_url: format!("http://{addr}"),
            target_hits: target.hits.clone(),
            _target: target,
            server,
        }
    }

    /// The plane exchange answers 307 elsewhere; login must fail and the
    /// credential-bearing POST must never be replayed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn browser_login_rejects_exchange_redirect_without_replaying_body() {
        let target = redirect_target().await;
        let redirect = mock_json_response(
            axum::http::StatusCode::TEMPORARY_REDIRECT,
            serde_json::json!({"data": null}),
        )
        .with_header(axum::http::header::LOCATION, &target.location);
        let plane = mock_browser_plane(Vec::new(), redirect).await;
        let state = plane.state.clone();
        let (login_result, _) = complete_mock_browser_login(&plane.plane_url, state.clone()).await;
        let err = login_result.unwrap_err();
        assert!(err.contains("refusing to follow redirects"), "{err}");
        assert_eq!(state.exchanges.lock().unwrap().len(), 1);
        assert_eq!(
            target.hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "redirect target received the credential-bearing exchange"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn browser_login_registration_rejects_redirect_without_replaying_body() {
        let rig = redirect_rig(axum::http::StatusCode::TEMPORARY_REDIRECT).await;
        let challenge = "A".repeat(43);
        let err = cli_auth_register(&rig.plane_url, &challenge, 49152, "of on test")
            .await
            .unwrap_err();
        let CliAuthRegisterError::Failure(message) = err else {
            panic!("registration redirect did not fail as a plain error: {err:?}");
        };
        assert!(
            message.contains("refusing to follow redirects"),
            "{message}"
        );
        assert_eq!(
            rig.target_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "redirect target received the registration"
        );
    }

    #[test]
    fn callback_pages_escape_and_mark_their_state() {
        let ok = callback_page_html(CallbackPage::Approved, "dash.example.com", "prod");
        assert!(ok.starts_with("<!doctype html>"));
        assert!(ok.contains("You're signed in"));
        assert!(ok.contains("<strong>dash.example.com</strong>"));
        assert!(ok.contains("<code>prod</code>"));
        assert!(ok.contains("prefers-color-scheme: light"));
        // Self-contained: no external stylesheets, scripts, images or fonts.
        for needle in ["<link", "<script", "src=", "@import", "url("] {
            assert!(!ok.contains(needle), "callback page references {needle}");
        }

        let hostile =
            callback_page_html(CallbackPage::Denied, "<script>alert(1)</script>", "a\"b'&");
        assert!(!hostile.contains("<script>alert"));
        assert!(hostile.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(hostile.contains("Sign-in denied"));

        let mismatch = callback_page_html(CallbackPage::Mismatch, "h", "p");
        assert!(mismatch.contains("Sign-in not completed"));
        assert!(mismatch.contains("class=\"icon err\""));
        assert!(html_escape("a\"b'&<>") == "a&quot;b&#39;&amp;&lt;&gt;");
    }

    #[test]
    fn login_plane_url_resolution_order() {
        let console = Some("https://dash.example.com");
        // Browser login with only a console URL: plane = console origin.
        assert_eq!(
            resolve_login_plane_url(None, None, console),
            "https://dash.example.com"
        );
        // An explicit --url always wins over the console origin.
        assert_eq!(
            resolve_login_plane_url(Some("https://api.example.com"), None, console),
            "https://api.example.com"
        );
        // So does OF_PLANE_URL.
        assert_eq!(
            resolve_login_plane_url(None, Some("https://env.example.com".into()), console),
            "https://env.example.com"
        );
        assert_eq!(
            resolve_login_plane_url(
                Some("https://api.example.com"),
                Some("https://env.example.com".into()),
                console
            ),
            "https://api.example.com"
        );
        // No console (non-browser login): the local all-in-one default.
        assert_eq!(
            resolve_login_plane_url(None, None, None),
            "http://127.0.0.1:8787"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn plane_preflight_rejects_redirect_without_following_it() {
        let rig = redirect_rig(axum::http::StatusCode::PERMANENT_REDIRECT).await;
        let err = plane_preflight(&rig.plane_url).await.unwrap_err();
        assert!(err.contains("refusing to follow redirects"), "{err}");
        assert_eq!(
            rig.target_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "redirect target received the preflight request"
        );
    }

    #[test]
    fn d1_export_import_stay_on_the_data_plane_dispatch() {
        // Regression: cmd_d1 once fell through to the management usage error
        // for export/import because this list omitted them even though
        // cmd_d1_data implemented both -- the commands were unreachable.
        for action in ["export", "import", "query", "time-travel"] {
            assert!(d1_data_plane_action(action), "{action} must be data-plane");
        }
        for action in ["list", "create", "delete", ""] {
            assert!(
                !d1_data_plane_action(action),
                "{action} must not be data-plane"
            );
        }
    }

    #[test]
    fn d1_import_upload_attestation_is_verified_fail_closed() {
        let good = serde_json::json!({"assetId": "a".repeat(26), "sha256": "ab", "bytes": 3});
        assert!(verify_import_upload_attestation(&good, "ab", 3).is_ok());
        // Torn upload: the plane stored different bytes than were sent.
        let torn = serde_json::json!({"assetId": "a".repeat(26), "sha256": "cd", "bytes": 3});
        assert!(verify_import_upload_attestation(&torn, "ab", 3).is_err());
        let short = serde_json::json!({"assetId": "a".repeat(26), "sha256": "ab", "bytes": 2});
        assert!(verify_import_upload_attestation(&short, "ab", 3).is_err());
        // Missing attestation fields are never a pass.
        let bare = serde_json::json!({"assetId": "a".repeat(26)});
        assert!(verify_import_upload_attestation(&bare, "ab", 3).is_err());
    }

    #[test]
    fn d1_csv_import_options_and_input_attestation_are_fail_closed() {
        let csv = argv(&[
            "import",
            "db",
            "--file",
            "in.csv",
            "--format",
            "csv",
            "--table",
            "users",
            "--null-empty",
        ]);
        assert_eq!(
            d1_csv_import_options(&csv).unwrap(),
            Some(("users".to_string(), Some(String::new())))
        );
        let repeated = argv(&[
            "import", "db", "--file", "x", "--format", "csv", "--table", "a", "--table", "b",
        ]);
        assert!(d1_csv_import_options(&repeated)
            .unwrap_err()
            .contains("at most once"));
        let sql = argv(&["import", "db", "--file", "in.sql"]);
        assert_eq!(d1_csv_import_options(&sql).unwrap(), None);
        for (args, needle) in [
            (
                argv(&["import", "db", "--file", "x", "--format", "csv"]),
                "requires --table",
            ),
            (
                argv(&["import", "db", "--file", "x", "--table", "users"]),
                "require --format csv",
            ),
            (
                argv(&[
                    "import",
                    "db",
                    "--file",
                    "x",
                    "--format",
                    "csv",
                    "--table",
                    "users",
                    "--null-value",
                    "NULL",
                    "--null-empty",
                ]),
                "not both",
            ),
        ] {
            let err = d1_csv_import_options(&args).unwrap_err();
            assert!(err.contains(needle), "{err}");
        }

        let good = serde_json::json!({"inputSha256": "ab", "inputBytes": 3});
        assert!(verify_csv_input_attestation(&good, "ab", 3).is_ok());
        let torn = serde_json::json!({"inputSha256": "cd", "inputBytes": 3});
        assert!(verify_csv_input_attestation(&torn, "ab", 3).is_err());
        let missing = serde_json::json!({"sha256": "ab", "bytes": 3});
        assert!(verify_csv_input_attestation(&missing, "ab", 3).is_err());
        assert_eq!(query_escape("a b/\u{2603}"), "a%20b%2F%E2%98%83");
    }

    #[test]
    fn deploy_target_mode_mixing_is_an_explicit_error() {
        let err = check_deploy_target_flag_mix(&argv(&["--root", "root", "--profile", "prod"]))
            .unwrap_err();
        assert!(err.contains("--root"), "{err}");
        assert!(err.contains("--profile"), "{err}");

        let err = check_deploy_target_flag_mix(&argv(&[
            "--url",
            "http://127.0.0.1:9090",
            "--team",
            "ci",
        ]))
        .unwrap_err();
        assert!(err.contains("standalone management"), "{err}");
        assert!(err.contains("--team"), "{err}");

        assert!(check_deploy_target_flag_mix(&argv(&[
            "--url",
            "http://127.0.0.1:9090",
            "--token-file",
            "mgmt-token",
        ]))
        .is_ok());
        assert!(check_deploy_target_flag_mix(&argv(&[
            "--profile",
            "prod",
            "--site",
            "http://127.0.0.1:8787",
            "--token-file",
            "plane-token",
            "--cell",
            "local",
            "--team",
            "ci",
        ]))
        .is_ok());
    }

    #[test]
    fn d1_option_syntax_action_matrix_and_end_of_options_are_strict() {
        let repeated = validate_d1_option_syntax(&argv(&[
            "migrations",
            "apply",
            "db",
            "--migration",
            "001=a.sql",
            "--migration",
            "002=b.sql",
        ]));
        assert!(repeated.is_ok(), "{repeated:?}");
        let duplicate = validate_d1_option_syntax(&argv(&[
            "query",
            "db",
            "--sql",
            "select 1",
            "--sql=select 2",
        ]))
        .unwrap_err();
        assert!(duplicate.contains("duplicate --sql"), "{duplicate}");
        let irrelevant = validate_d1_action_options(
            &argv(&["query", "db", "--sql", "select 1", "--dry-run"]),
            &positional(&argv(&["query", "db", "--sql", "select 1", "--dry-run"])),
            "query",
        )
        .unwrap_err();
        assert!(
            irrelevant.contains("--dry-run is not valid"),
            "{irrelevant}"
        );

        // `--` protects option-looking SQL/text from lookup helpers: neither
        // the syntax validator nor `arg` may scan past the marker.
        let dashed = argv(&["query", "--", "--sql", "select 1"]);
        assert!(validate_d1_option_syntax(&dashed).is_ok());
        assert!(arg(d1_option_args(&dashed), "--sql").is_none());
        assert_eq!(positional(&dashed), vec!["query", "--sql", "select 1"]);
    }

    #[test]
    fn d1_params_validate_wire_supported_shapes() {
        let ok = d1_params_payload(&argv(&[
            "query",
            "db",
            "--params",
            r#"[null,1.5,"x",[0,127,255]]"#,
        ]));
        assert!(ok.is_ok(), "{ok:?}");
        for (raw, needle) in [
            ("[true]", "booleans and objects are not D1 parameters"),
            ("[{}]", "booleans and objects are not D1 parameters"),
            ("[[256]]", "integer byte 0-255"),
            ("[[1.5]]", "integer byte 0-255"),
        ] {
            let err = d1_params_payload(&argv(&["query", "db", "--params", raw])).unwrap_err();
            assert!(err.contains(needle), "{err}");
        }
    }

    #[test]
    fn d1_sizes_follow_plane_units_and_enforce_transport_cap() {
        // zod string.max uses UTF-16 units. Astral SQL may therefore be more
        // UTF-8 bytes than 100 KiB while still being exactly 100k units.
        let astral_sql = "\u{1f600}".repeat(50 * 1024);
        let sql = d1_sql_input(&argv(&["query", "db", "--sql", &astral_sql]));
        assert!(sql.is_ok(), "{sql:?}");
        let too_many_units = "x".repeat(100 * 1024 + 1);
        assert!(d1_sql_input(&argv(&["query", "db", "--sql", &too_many_units])).is_err());

        let oversized = serde_json::json!({
            "migrations": [{"name": "001", "sql": "x".repeat(1024 * 1024)}]
        });
        let err = validate_d1_plane_body("migrations", &oversized).unwrap_err();
        assert!(err.contains("plane JSON body limit"), "{err}");
    }

    #[test]
    fn d1_time_travel_timestamp_accepts_wrangler_spellings() {
        let seconds =
            d1_time_travel_payload(&argv(&["time-travel", "db", "--timestamp", "1700000000"]))
                .unwrap();
        assert_eq!(seconds["atMs"], serde_json::json!(1_700_000_000_000_u64));
        let rfc3339 = d1_time_travel_payload(&argv(&[
            "time-travel",
            "db",
            "--timestamp",
            "2023-11-14T22:13:20Z",
        ]))
        .unwrap();
        assert_eq!(rfc3339["atMs"], serde_json::json!(1_700_000_000_000_u64));
        assert!(d1_time_travel_payload(&argv(&[
            "time-travel",
            "db",
            "--at",
            "1700000000000",
            "--timestamp",
            "1700000000",
        ]))
        .is_err());
        assert!(d1_time_travel_payload(&argv(
            &["time-travel", "db", "--timestamp", "not-a-time",]
        ))
        .is_err());
    }

    #[test]
    fn kv_option_syntax_is_strict() {
        let unknown = validate_kv_option_syntax(&argv(&["key", "get", "k", "--namespaec-id", "x"]))
            .unwrap_err();
        assert!(unknown.contains("unknown kv option"), "{unknown}");
        let missing =
            validate_kv_option_syntax(&argv(&["key", "get", "k", "--namespace"])).unwrap_err();
        assert!(missing.contains("requires a value"), "{missing}");
        let duplicate = validate_kv_option_syntax(&argv(&[
            "key",
            "get",
            "k",
            "--namespace",
            "one",
            "--namespace=two",
        ]))
        .unwrap_err();
        assert!(duplicate.contains("duplicate --namespace"), "{duplicate}");
        let irrelevant = validate_kv_action_options(
            &argv(&[
                "key",
                "get",
                "k",
                "--namespace",
                "cache",
                "--expiration",
                "9999999999",
            ]),
            &["--namespace-id", "--namespace", "--wait-ms"],
            "of kv key",
        )
        .unwrap_err();
        assert!(
            irrelevant.contains("--expiration is not valid"),
            "{irrelevant}"
        );
    }

    #[test]
    fn kv_namespace_shapes_match_plane_contract() {
        validate_kv_namespace_title(&"e".repeat(63)).unwrap();
        // 63 non-ASCII BMP characters are 63 UTF-16 units even though they
        // are 126 UTF-8 bytes; zod's max(63) accepts them.
        validate_kv_namespace_title(&"\u{e9}".repeat(63)).unwrap();
        assert!(validate_kv_namespace_title(&"e".repeat(64)).is_err());
        validate_kv_namespace_id("aaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        assert!(validate_kv_namespace_id("cache").is_err());
        assert!(validate_kv_namespace_id("AAAAAAAAAAAAAAAAAAAAAAAAAA").is_err());
    }

    #[test]
    fn kv_put_accepts_wrangler_ttl_alias_and_rejects_conflicts() {
        let payload = kv_put_payload(&argv(&["--ttl", "60"]), "k", "v".into()).unwrap();
        assert_eq!(payload["expirationTtl"], 60);
        let conflict = kv_put_payload(
            &argv(&["--ttl", "60", "--expiration-ttl", "120"]),
            "k",
            "v".into(),
        )
        .unwrap_err();
        assert!(conflict.contains("only one"), "{conflict}");
    }

    #[test]
    fn kv_bulk_accepts_wrangler_field_names_and_stays_text_only() {
        let payload =
            kv_bulk_put_payload(r#"[{"key":"a","value":"v","expiration_ttl":60,"base64":false}]"#)
                .unwrap();
        let entry = &payload["entries"][0];
        assert_eq!(entry["expirationTtl"], 60);
        assert!(entry.get("expiration_ttl").is_none());
        assert!(entry.get("base64").is_none());

        let conflict = kv_bulk_put_payload(
            r#"[{"key":"a","value":"v","expiration_ttl":60,"expirationTtl":120}]"#,
        )
        .unwrap_err();
        assert!(
            conflict.contains("both expiration_ttl and expirationTtl"),
            "{conflict}"
        );
        let binary =
            kv_bulk_put_payload(r#"[{"key":"a","value":"AA==","base64":true}]"#).unwrap_err();
        assert!(binary.contains("not supported"), "{binary}");

        let delete = kv_bulk_delete_payload(r#"["a",{"name":"b"}]"#).unwrap();
        assert_eq!(delete["keys"], serde_json::json!(["a", "b"]));
    }

    #[test]
    fn r2_option_syntax_is_strict_and_action_aware() {
        let unknown =
            validate_r2_option_syntax(&argv(&["object", "get", "k", "--buckt", "x"])).unwrap_err();
        assert!(unknown.contains("unknown r2 option"), "{unknown}");
        let missing =
            validate_r2_option_syntax(&argv(&["object", "get", "k", "--bucket"])).unwrap_err();
        assert!(missing.contains("--bucket requires a value"), "{missing}");
        let duplicate = validate_r2_option_syntax(&argv(&[
            "object",
            "get",
            "k",
            "--bucket",
            "one",
            "--bucket=two",
        ]))
        .unwrap_err();
        assert!(duplicate.contains("duplicate --bucket"), "{duplicate}");
        let bare_value =
            validate_r2_option_syntax(&argv(&["object", "put", "k", "--pipe=true"])).unwrap_err();
        assert!(bare_value.contains("does not take a value"), "{bare_value}");
        let irrelevant = validate_resource_action_options(
            &argv(&[
                "object",
                "get",
                "k",
                "--bucket",
                "media",
                "--content-type",
                "text/plain",
            ]),
            &["--bucket", "--output", "--file", "--pipe", "--wait-ms"],
            "of r2 object get",
        )
        .unwrap_err();
        assert!(
            irrelevant.contains("--content-type is not valid"),
            "{irrelevant}"
        );
    }

    #[test]
    fn r2_object_target_supports_wrangler_object_path_and_end_of_options() {
        let args = argv(&["object", "get", "media/dir/file.bin"]);
        let pos = positional(&args);
        let (bucket, operands) = r2_object_target(r2_option_args(&args), &pos).unwrap();
        assert_eq!(bucket, "media");
        assert_eq!(operands, vec!["dir/file.bin"]);

        let args = argv(&["object", "get", "--bucket", "media", "--", "--dash-key"]);
        let pos = positional(&args);
        assert_eq!(pos, vec!["object", "get", "--dash-key"]);
        let (bucket, operands) = r2_object_target(r2_option_args(&args), &pos).unwrap();
        assert_eq!(bucket, "media");
        assert_eq!(operands, vec!["--dash-key"]);

        let args = argv(&["object", "get", "key-without-slash"]);
        let pos = positional(&args);
        let err = r2_object_target(r2_option_args(&args), &pos).unwrap_err();
        assert!(err.contains("require --bucket"), "{err}");
    }

    #[test]
    fn r2_put_payload_is_byte_exact_and_validates_metadata() {
        use base64::Engine;
        let bytes = [0, 1, 2, 0xff, 0xfe, b'z'];
        let payload = r2_put_payload(
            &argv(&[
                "--content-type",
                "application/octet-stream",
                "--metadata",
                "{\"a\":\"b\"}",
            ]),
            "bin.dat",
            bytes.to_vec(),
        )
        .unwrap();
        let encoded = payload["bodyBase64"].as_str().unwrap();
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .unwrap(),
            bytes
        );
        assert_eq!(payload["contentType"], "application/octet-stream");
        assert_eq!(payload["customMetadata"]["a"], "b");

        let bad =
            r2_put_payload(&argv(&["--metadata", "{\"n\":1}"]), "bin.dat", vec![]).unwrap_err();
        assert!(bad.contains("values must be strings"), "{bad}");
        let bad_type =
            r2_put_payload(&argv(&["--content-type", "bad\ntype"]), "bin.dat", vec![]).unwrap_err();
        assert!(bad_type.contains("--content-type"), "{bad_type}");
    }

    #[test]
    fn r2_input_and_output_mode_conflicts_are_explicit() {
        let pos = argv(&["object", "put", "key", "inline"]);
        let err = r2_put_body(&argv(&["--file", "x", "--pipe"]), &pos).unwrap_err();
        assert!(err.contains("use only one"), "{err}");
        let err = r2_get_output(&argv(&["--output", "x", "--pipe"])).unwrap_err();
        assert!(err.contains("use only one"), "{err}");
        assert_eq!(r2_get_output(&argv(&["--pipe"])).unwrap(), Some("-".into()));
        assert_eq!(
            r2_get_output(&argv(&["--file", "out.bin"])).unwrap(),
            Some("out.bin".into())
        );
    }

    #[test]
    fn r2_max_inline_object_crosses_the_route_specific_json_budget() {
        let body = vec![0xa5; 4 * 1024 * 1024];
        let payload = r2_put_payload(&argv(&[]), "large.bin", body).unwrap();
        let encoded_len = payload["bodyBase64"].as_str().unwrap().len();
        assert!(encoded_len > PLANE_JSON_BODY_MAX_BYTES);
        let body =
            scoped_cell_op_body("R2_PUT", payload, PLANE_R2_OP_JSON_BODY_MAX_BYTES, "r2").unwrap();
        let serialized = serde_json::to_vec(&body).unwrap().len();
        assert!(serialized < PLANE_R2_OP_JSON_BODY_MAX_BYTES);
    }

    #[test]
    fn deploy_plane_error_classes_auth_scope_and_transport_without_tokens() {
        let profile = of_local::plane::PlaneProfile {
            url: "http://127.0.0.1:8787".into(),
            token: "credential-that-must-not-leak-0123456789abcdef".into(),
            cell_id: Some("local".into()),
            team_id: Some("ci".into()),
        };
        let auth = deploy_plane_error(&profile, "plane API HTTP 401 [E2E]: bad token");
        assert!(auth.contains("of login"), "{auth}");
        assert!(auth.contains("rejected"), "{auth}");
        let scope = deploy_plane_error(
            &profile,
            "plane API HTTP 403 [E2E]: API key lacks the required scope 'workers:read'",
        );
        assert!(scope.contains("workers:read"), "{scope}");
        assert!(scope.contains("workers:write"), "{scope}");
        let transport = deploy_plane_error(&profile, "plane request failed: connection refused");
        assert!(transport.contains("could not reach"), "{transport}");
        assert!(transport.contains("127.0.0.1:8787"), "{transport}");
        for rendered in [auth, scope, transport] {
            assert!(!rendered.contains(&profile.token), "{rendered}");
        }
    }

    #[test]
    fn failover_fence_request_shape() {
        let class = "d".repeat(64);
        let (body, key, path) =
            build_failover_fence_request("t1", "w_1", &class, "7", "pod-b").unwrap();
        assert_eq!(path, "/v1/do/failover-fence");
        assert_eq!(key, format!("t1:w_1:{class}:7"));
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["tenantId"], "t1");
        assert_eq!(v["workerId"], "w_1");
        assert_eq!(v["uniqueKey"], class.as_str());
        assert_eq!(v["expectEpoch"], 7);
        assert_eq!(v["reservedFor"], "pod-b");
        assert_eq!(v.as_object().unwrap().len(), 5);
        // Leading-zero epochs normalise so the key matches the body.
        let (_, key, _) = build_failover_fence_request("t1", "w", &class, "007", "p").unwrap();
        assert!(key.ends_with(":7"));
        for bad in ["", "a/b", "a b", &"x".repeat(65)] {
            assert!(build_failover_fence_request("t", "w", &class, "1", bad).is_err());
        }
        assert!(build_failover_fence_request("t", "w", &class, "-1", "p").is_err());
        assert!(build_failover_fence_request("t", "w", &class, "x", "p").is_err());
    }

    fn test_key() -> snapshot_protocol::TrustedKey {
        snapshot_protocol::TrustedKey {
            key_id: "test-key".to_string(),
            public_key: "MCowBQYDK2VwAyEAO4cbNjsO7FQzisOvZshKKMa67lIim3ikig7RdntOAZM=".to_string(),
        }
    }

    #[test]
    fn write_configs_renders_container_wiring_only_when_enabled() {
        let root = of_securefs::ShortRoot::new("of-of-init-cfg").unwrap();
        let out = root.path().join("cfg");
        let image = format!("registry.example/proxy@sha256:{}", "a".repeat(64));
        let args = vec![
            "of".to_string(),
            "--enable-containers".to_string(),
            "--container-egress-interceptor-image".to_string(),
            image.clone(),
        ];
        write_configs(&out, root.path(), &test_key(), "capnp", &args).unwrap();
        let host = std::fs::read_to_string(out.join("of-host.toml")).unwrap();
        let canonical_root = root.path().canonicalize().unwrap();
        assert!(!host.contains("__OF_CONTAINER_RENDER_CONFIG__"));
        // The container-agent SOCKET dir follows the socket tree — on
        // a deep-enough root (and macOS `/private/tmp` makes even
        // short test roots deep) that is the relocated runtime base;
        // the descriptor/secret/credential dirs are data and never
        // move.
        let tree = of_local::sockroot::SockTree::paths(root.path());
        assert!(host.contains(&format!(
            "containerAgentDir = \"{}\"",
            tree.container_agent_sock_dir(root.path()).display()
        )));
        assert!(host.contains(&format!(
            "containerAgentDescriptorDir = \"{}/container-agent/descriptors\"",
            canonical_root.display()
        )));
        assert!(host.contains(&format!(
            "containerAgentSecretDir = \"{}/container-agent/secrets\"",
            canonical_root.display()
        )));
        assert!(host.contains(&format!("containerEgressInterceptorImage = \"{image}\"")));
        if let Some(base) = tree.runtime_base() {
            let _ = std::fs::remove_dir_all(base);
        }
    }

    /// #862 regression (attack): another local user pre-creates the
    /// old predictable config-diff directory
    /// (`$TMPDIR/of-cfg-diff-<pid>`) as a symlink to a directory they
    /// control, with forged rendered configs inside. `config_diff`
    /// must not write through that symlink, read the forged files
    /// back, or remove the planted link: prospective configs are
    /// rendered in memory, so an unchanged root reports no diff and
    /// the attacker's directory is left byte-for-byte untouched.
    #[cfg(unix)]
    #[test]
    fn config_diff_ignores_squatted_predictable_tmp_dir() {
        let root = of_securefs::ShortRoot::new("of862diff").unwrap();
        let args = vec!["of".to_string()];
        write_configs(
            &of_local::layout::config_dir(root.path()),
            root.path(),
            &test_key(),
            "capnp",
            &args,
        )
        .unwrap();
        let attacker = of_securefs::ShortRoot::new("of862atk").unwrap();
        let forged = "forgedField = \"attacker-controlled\"\n";
        for name in ["of-host.toml", "of-provider.toml", "of-sql.toml"] {
            std::fs::write(attacker.path().join(name), forged).unwrap();
        }
        let predictable = std::env::temp_dir().join(format!("of-cfg-diff-{}", std::process::id()));
        // Clear any leftover from a previous run of this pid, then
        // plant the squat exactly as a local attacker would.
        if let Ok(meta) = std::fs::symlink_metadata(&predictable) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                let _ = std::fs::remove_dir_all(&predictable);
            } else {
                let _ = std::fs::remove_file(&predictable);
            }
        }
        std::os::unix::fs::symlink(attacker.path(), &predictable).unwrap();
        // Collect results first, clean up the plant, then assert --
        // a failed assert must not leave the symlink behind.
        let diff = config_diff(root.path(), &test_key(), "capnp", &args).unwrap();
        let still_link = std::fs::symlink_metadata(&predictable)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        let attacker_after: Vec<String> = ["of-host.toml", "of-provider.toml", "of-sql.toml"]
            .iter()
            .map(|name| std::fs::read_to_string(attacker.path().join(name)).unwrap_or_default())
            .collect();
        let _ = std::fs::remove_file(&predictable);
        if let Some(base) = of_local::sockroot::SockTree::paths(root.path()).runtime_base() {
            let _ = std::fs::remove_dir_all(base);
        }
        assert!(
            diff.is_empty(),
            "unchanged root must report no diff: {diff:?}"
        );
        assert!(still_link, "planted symlink must be left alone");
        assert!(
            attacker_after.iter().all(|c| c == forged),
            "config_diff must not write through the squatted symlink: {attacker_after:?}"
        );
    }

    /// #862 regression (in-memory diff): a changed value on disk is
    /// reported by bare field name, but field-like text carrying
    /// terminal escape characters is never echoed into the diff the
    /// operator sees.
    #[test]
    fn config_diff_reports_changed_fields_without_unsafe_names() {
        let root = of_securefs::ShortRoot::new("of862chg").unwrap();
        let args = vec!["of".to_string()];
        let cfg_dir = of_local::layout::config_dir(root.path());
        write_configs(&cfg_dir, root.path(), &test_key(), "capnp", &args).unwrap();
        let host_path = cfg_dir.join("of-host.toml");
        let mut old = std::fs::read_to_string(&host_path).unwrap();
        old = old.replace(
            "listenAddr = \"127.0.0.1:8080\"",
            "listenAddr = \"127.0.0.1:9999\"",
        );
        old.push_str("\u{1b}[31mevil\u{1b}[0m = \"x\"\n");
        std::fs::write(&host_path, &old).unwrap();
        let diff = config_diff(root.path(), &test_key(), "capnp", &args).unwrap();
        if let Some(base) = of_local::sockroot::SockTree::paths(root.path()).runtime_base() {
            let _ = std::fs::remove_dir_all(base);
        }
        assert!(diff.iter().any(|c| c == "listenAddr"), "{diff:?}");
        assert!(diff.iter().any(|c| c == "of-host.toml"), "{diff:?}");
        for entry in &diff {
            assert!(!entry.contains('\u{1b}'), "escape in diff entry: {entry:?}");
            assert!(
                !entry.contains("evil"),
                "forged field in diff entry: {entry:?}"
            );
        }
    }

    /// #599 regression (attack): another local user squats the
    /// deterministic relocated runtime base in the shared /tmp and
    /// plants a listener at the management socket. `of health`
    /// must refuse before connecting, so the planted listener
    /// receives nothing -- in particular not the bearer token.
    #[test]
    fn health_refuses_to_send_token_to_squatted_relocated_socket() {
        use std::io::Read;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicBool, Ordering};
        let guard = match of_securefs::ShortRoot::new("of599h") {
            Ok(r) => r,
            Err(e) => {
                eprintln!("SKIP: /tmp not writable ({e})");
                return;
            }
        };
        let root = guard.path().join("deep").join("x".repeat(100));
        std::fs::create_dir_all(root.join("mgmt")).unwrap();
        let token = "dummy-health-token-0123456789abcdef";
        std::fs::write(root.join("mgmt/token"), token).unwrap();
        let base = of_local::sockroot::SockTree::paths(&root)
            .runtime_base()
            .expect("deep root relocates")
            .to_path_buf();
        if base.exists() {
            eprintln!("SKIP: runtime base already exists");
            return;
        }
        // The squat: a loose base (no marker) with a listener at
        // the deterministic management socket path.
        let sock = base.join("m/of.sock");
        std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let server = std::thread::spawn(move || -> Option<String> {
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        let mut buf = Vec::new();
                        let _ = stream.read_to_end(&mut buf);
                        return Some(String::from_utf8_lossy(&buf).into_owned());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if stop_thread.load(Ordering::SeqCst) {
                            return None;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => return None,
                }
            }
        });
        let err = cmd_health(&root, false).unwrap_err();
        stop.store(true, Ordering::SeqCst);
        let captured = server.join().unwrap();
        assert!(
            captured.is_none(),
            "squatted listener must receive nothing, got {captured:?}"
        );
        assert!(err.contains("socket runtime dir"), "{err}");
        assert!(
            !err.contains(token),
            "token must not leak into error: {err}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// #599 regression (legitimate path): with a properly
    /// setup-created base (`0700`, correct marker), `of health`
    /// still dials the relocated socket and sends the token.
    #[test]
    fn health_sends_token_to_validated_relocated_socket() {
        use std::io::{Read, Write};
        use std::os::unix::fs::PermissionsExt;
        let guard = match of_securefs::ShortRoot::new("of599ok") {
            Ok(r) => r,
            Err(e) => {
                eprintln!("SKIP: /tmp not writable ({e})");
                return;
            }
        };
        let root = guard.path().join("deep").join("x".repeat(100));
        std::fs::create_dir_all(root.join("mgmt")).unwrap();
        let token = "dummy-health-token-0123456789abcdef";
        std::fs::write(root.join("mgmt/token"), token).unwrap();
        let base = of_local::sockroot::SockTree::paths(&root)
            .runtime_base()
            .expect("deep root relocates")
            .to_path_buf();
        if base.exists() {
            eprintln!("SKIP: runtime base already exists");
            return;
        }
        let sock = base.join("m/of.sock");
        std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let marker = root.canonicalize().unwrap().display().to_string();
        std::fs::write(base.join(".of-root"), marker).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(300)));
            let mut buf = Vec::new();
            let _ = stream.read_to_end(&mut buf);
            let body = "{\"healthy\":true}";
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            String::from_utf8_lossy(&buf).into_owned()
        });
        let result = cmd_health(&root, false);
        let captured = server.join().unwrap();
        assert!(result.is_ok(), "{result:?}");
        assert!(captured.contains("/healthz"), "{captured}");
        assert!(
            captured.contains(&format!("Bearer {token}")),
            "validated socket must still receive the token: {captured}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// #599 regression (forged status): `of status` must not read
    /// `host-status.json` through a squatted runtime base.
    #[test]
    fn host_status_view_ignores_forged_status_in_squatted_base() {
        use std::os::unix::fs::PermissionsExt;
        let guard = match of_securefs::ShortRoot::new("of599s") {
            Ok(r) => r,
            Err(e) => {
                eprintln!("SKIP: /tmp not writable ({e})");
                return;
            }
        };
        let root = guard.path().join("deep").join("x".repeat(100));
        std::fs::create_dir_all(&root).unwrap();
        let base = of_local::sockroot::SockTree::paths(&root)
            .runtime_base()
            .expect("deep root relocates")
            .to_path_buf();
        if base.exists() {
            eprintln!("SKIP: runtime base already exists");
            return;
        }
        std::fs::create_dir_all(base.join("w")).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(base.join("w/host-status.json"), "{\"forged\":true}").unwrap();
        let view = host_status_view(&root);
        assert_eq!(view["running"], false, "{view}");
        let err = view["error"].as_str().expect("refusal reason");
        assert!(err.contains("socket runtime dir"), "{err}");
        assert!(
            !view.to_string().contains("forged"),
            "planted status must not surface: {view}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn container_wiring_requires_digest_image_and_enable_flag() {
        let root = of_securefs::ShortRoot::new("of-of-init-bad").unwrap();
        let out = root.path().join("cfg");
        let image = format!("registry.example/proxy@sha256:{}", "a".repeat(64));
        let without_enable = vec![
            "of".to_string(),
            "--container-egress-interceptor-image".to_string(),
            image,
        ];
        assert!(write_configs(&out, root.path(), &test_key(), "capnp", &without_enable).is_err());
        let mutable = vec![
            "of".to_string(),
            "--enable-containers".to_string(),
            "--container-egress-interceptor-image".to_string(),
            "registry.example/proxy:latest".to_string(),
        ];
        assert!(write_configs(&out, root.path(), &test_key(), "capnp", &mutable).is_err());
    }

    #[test]
    fn container_build_env_secret_is_an_action_local_bare_flag() {
        let create = argv(&["create", "web", "--secret-file", "-"]);
        assert_eq!(positional(&create), vec!["create", "web"]);
        let build_env = argv(&["build-env", "set", "web", "NPM_TOKEN", "--secret"]);
        assert_eq!(
            positional_with_bare(&build_env, &["--secret"]),
            vec!["build-env", "set", "web", "NPM_TOKEN"]
        );
    }

    #[test]
    fn container_create_secret_file_entries_are_bounded_without_value_leaks() {
        let entries =
            parse_container_secret_entries("TOKEN=shh\nexport SECOND='two words'\n").unwrap();
        assert_eq!(
            entries,
            vec![
                serde_json::json!({"name": "SECOND", "value": "two words"}),
                serde_json::json!({"name": "TOKEN", "value": "shh"}),
            ]
        );
        assert!(parse_container_secret_entries("# no entries\n")
            .unwrap_err()
            .contains("at least one"));
        let malformed = parse_container_secret_entries("TOKEN=shh\nBROKEN\n").unwrap_err();
        assert!(malformed.contains("line 2"), "{malformed}");
        assert!(!malformed.contains("shh"), "{malformed}");
        assert!(parse_container_secret_entries("TOKEN=\n")
            .unwrap_err()
            .contains("empty value"));
        assert!(parse_container_secret_entries("TOKEN=a\0b\n")
            .unwrap_err()
            .contains("without NUL"));
        let oversized = format!(
            "TOKEN={}\n",
            "x".repeat(CONTAINER_SECRET_VALUE_MAX_BYTES + 1)
        );
        assert!(parse_container_secret_entries(&oversized)
            .unwrap_err()
            .contains("at most"));
        let redacted = redact_container_create_error(
            "plane echoed shh back".to_string(),
            &["shh".to_string()],
        );
        assert_eq!(redacted, "plane echoed <redacted> back");
    }

    #[test]
    fn container_create_rejects_legacy_secret_argv_without_echoing_it() {
        for args in [
            argv(&["create", "web", "--secret", "TOKEN=needless-secret"]),
            argv(&["create", "web", "--secret=TOKEN=needless-secret"]),
        ] {
            let err = reject_container_create_argv_secret(&args).unwrap_err();
            assert!(err.contains("must not be passed in argv"), "{err}");
            assert!(!err.contains("needless-secret"), "{err}");
        }
        assert!(reject_container_create_argv_secret(&argv(&[
            "create",
            "web",
            "--secret-file",
            "-",
        ]))
        .is_ok());
    }

    #[tokio::test]
    async fn container_create_refuses_argv_secret_before_plane_context() {
        for args in [
            argv(&[
                "create",
                "web",
                "--image",
                "nginx:latest",
                "--port",
                "http:80",
                "--secret",
                "TOKEN=dispatch-secret",
            ]),
            argv(&[
                "create",
                "web",
                "--image",
                "nginx:latest",
                "--port",
                "http:80",
                "--secret=TOKEN=dispatch-secret",
            ]),
            // Malformed arity must not fall back to a usage error that hides
            // the argv exposure.
            argv(&["create", "--secret", "TOKEN=dispatch-secret"]),
        ] {
            let err = cmd_containers(&args)
                .await
                .expect_err("secret values in argv must be refused");
            assert!(err.contains("must not be passed in argv"), "{err}");
            assert!(!err.contains("dispatch-secret"), "{err}");
        }
    }

    #[test]
    fn container_build_env_spec_validation_and_secret_shape() {
        let (name, value) = parse_container_build_env_spec("PUBLIC=value", false).unwrap();
        assert_eq!(name, "PUBLIC");
        assert_eq!(value.as_deref(), Some("value"));
        let (secret_name, secret_value) =
            parse_container_build_env_spec("NPM_TOKEN", true).unwrap();
        assert_eq!(secret_name, "NPM_TOKEN");
        assert_eq!(secret_value, None);
        assert!(parse_container_build_env_spec("NPM_TOKEN=inline", true)
            .unwrap_err()
            .contains("must not be passed in argv"));
        assert!(parse_container_build_env_spec("NO_EQUALS", false)
            .unwrap_err()
            .contains("KEY=VALUE"));
        for reserved in [
            "CI",
            "PATH",
            "OPENFLARE_X",
            "PLANE_X",
            "GIT_RUNNER_X",
            "DOCKER_X",
        ] {
            assert!(
                valid_container_build_env_name(reserved).is_err(),
                "{reserved}"
            );
        }
        assert!(valid_container_build_env_name("VALID_NAME_123").is_ok());
        assert!(valid_container_build_env_name("1BAD").is_err());
    }

    #[test]
    fn container_build_env_whole_set_preserves_stored_secrets_by_omission() {
        let current = serde_json::json!({
            "revision": "rev-1",
            "variables": [
                {"name": "NPM_TOKEN", "secret": true},
                {"name": "RELEASE_CHANNEL", "secret": false, "value": "stable"},
            ],
        });
        let updated =
            container_build_env_updated_variables(&current, "RELEASE_CHANNEL", false, "beta")
                .unwrap();
        assert_eq!(
            updated,
            vec![
                serde_json::json!({"name": "NPM_TOKEN", "secret": true}),
                serde_json::json!({"name": "RELEASE_CHANNEL", "secret": false, "value": "beta"}),
            ]
        );
        let new_secret =
            container_build_env_updated_variables(&current, "NEW_SECRET", true, "shh").unwrap();
        assert!(new_secret.iter().any(|row| {
            row.get("name").and_then(|v| v.as_str()) == Some("NEW_SECRET")
                && row.get("value").and_then(|v| v.as_str()) == Some("shh")
        }));
    }

    #[test]
    fn container_build_env_response_redacts_secret_values_even_when_malformed() {
        let response = serde_json::json!({
            "revision": "rev-1",
            "variables": [
                {"name": "NPM_TOKEN", "secret": true, "value": "must-not-print"},
                {"name": "PUBLIC", "secret": false, "value": "visible"},
            ],
        });
        let redacted = redact_container_build_env_response(&response);
        assert!(!serde_json::to_string(&redacted)
            .unwrap()
            .contains("must-not-print"));
        assert_eq!(redacted["variables"][1]["value"].as_str(), Some("visible"));
    }

    #[test]
    fn step_up_challenge_is_an_actionable_cli_error() {
        let envelope = serde_json::json!({
            "data": null,
            "error": {
                "code": "OF_STEP_UP_REQUIRED",
                "message": "Confirm it is you to continue.",
                "action": "containers.build_environment.set",
                "label": "Set the sealed container build environment",
                "methods": ["totp"],
                "mode": "always",
                "resource": "/api/v1/cells/local/teams/e2e/containers/web/build-environment",
            },
        });
        let error = container_build_env_step_up_error(&envelope).unwrap();
        assert!(error.contains("cannot perform a console second-factor step-up"));
        assert!(error.contains("scoped API key"));
        assert!(container_build_env_step_up_error(&serde_json::json!({
            "error": {"code": "E2E", "message": "plain"}
        }))
        .is_none());
    }

    #[test]
    fn queue_option_syntax_action_matrix_and_end_of_options_are_strict() {
        let duplicate = validate_queue_option_syntax(&argv(&[
            "send",
            "q",
            "body",
            "--content-type",
            "text",
            "--content-type=json",
        ]))
        .unwrap_err();
        assert!(
            duplicate.contains("duplicate --content-type"),
            "{duplicate}"
        );
        let unknown =
            validate_queue_option_syntax(&argv(&["pull", "q", "--batch-siz", "2"])).unwrap_err();
        assert!(unknown.contains("unknown queues option"), "{unknown}");
        let irrelevant = validate_queue_action_options(
            &argv(&["stats", "q", "--wait-ms", "1"]),
            &positional(&argv(&["stats", "q", "--wait-ms", "1"])),
            "stats",
        )
        .unwrap_err();
        assert!(
            irrelevant.contains("--wait-ms is not valid"),
            "{irrelevant}"
        );
        let dashed = argv(&["send", "--", "cli-queue", "--dash-body"]);
        assert!(validate_queue_option_syntax(&dashed).is_ok());
        assert_eq!(
            positional(&dashed),
            vec!["send", "cli-queue", "--dash-body"]
        );
        assert!(arg(queue_option_args(&dashed), "--content-type").is_none());
    }

    #[test]
    fn queue_send_uses_runtime_utf8_byte_boundary() {
        let exact = "x".repeat(QUEUE_MESSAGE_MAX_BYTES);
        let ok = queue_send_parts(
            &argv(&["send", "q", &exact, "--content-type", "text"]),
            &positional(&argv(&["send", "q", &exact, "--content-type", "text"])),
        );
        assert!(ok.is_ok(), "{ok:?}");
        let oversized = "x".repeat(QUEUE_MESSAGE_MAX_BYTES + 1);
        let err = queue_send_parts(
            &argv(&["send", "q", &oversized]),
            &positional(&argv(&["send", "q", &oversized])),
        )
        .unwrap_err();
        assert!(err.contains("1-128000 bytes"), "{err}");
        // A non-ASCII string is constrained by encoded UTF-8 bytes, not by
        // character count or the plane schema's larger UTF-16-unit cap.
        let unicode = "\u{1f600}".repeat(32_001);
        assert!(queue_send_parts(
            &argv(&["send", "q", &unicode]),
            &positional(&argv(&["send", "q", &unicode])),
        )
        .is_err());
        let json = queue_send_parts(
            &argv(&["send", "q", "{broken", "--content-type", "json"]),
            &positional(&argv(&["send", "q", "{broken", "--content-type", "json"])),
        )
        .unwrap_err();
        assert!(json.contains("not valid JSON"), "{json}");
    }

    #[test]
    fn queue_delivery_delay_aliases_are_mutually_exclusive_and_bounded() {
        let one =
            queue_delivery_delay(&argv(&["create", "q", "--delivery-delay-secs", "7"])).unwrap();
        assert_eq!(one, Some(7));
        let other =
            queue_delivery_delay(&argv(&["create", "q", "--delivery-delay-seconds", "8"])).unwrap();
        assert_eq!(other, Some(8));
        assert!(queue_delivery_delay(&argv(&[
            "create",
            "q",
            "--delivery-delay-secs",
            "7",
            "--delivery-delay-seconds",
            "7",
        ]))
        .unwrap_err()
        .contains("not both"));
        assert!(
            queue_delivery_delay(&argv(&["create", "q", "--delivery-delay-secs", "86401"]))
                .unwrap_err()
                .contains("0-86400")
        );
    }

    #[test]
    fn queue_ack_payload_shape_is_strict_and_defaults_are_explicit() {
        let normalized = normalize_queue_ack_payload(serde_json::json!({
            "acks": [{"lease_id": "lease-1"}],
            "retries": [{"lease_id": "lease-2", "delay_seconds": 7}],
        }))
        .unwrap();
        assert_eq!(normalized["acks"][0]["lease_id"], "lease-1");
        assert_eq!(normalized["retries"][0]["delay_seconds"], 7);
        let defaulted = normalize_queue_ack_payload(serde_json::json!({})).unwrap();
        assert_eq!(defaulted, serde_json::json!({"acks": [], "retries": []}));
        for (value, needle) in [
            (
                serde_json::json!({"acks": [{"lease_id": "x", "delay_seconds": 1}]}),
                "unknown field",
            ),
            (
                serde_json::json!({"retries": [{"lease_id": "x", "delay_seconds": 86401}]}),
                "0-86400",
            ),
            (serde_json::json!({"acks": [{"lease_id": ""}]}), "1-512"),
            (serde_json::json!({"extra": true}), "unknown field"),
        ] {
            let err = normalize_queue_ack_payload(value).unwrap_err();
            assert!(err.contains(needle), "{err}");
        }
    }

    #[test]
    fn queue_submission_errors_distinguish_transport_from_typed_plane_errors() {
        let transport = queue_op_submit_error(
            "send",
            "plane request failed: connection reset".to_string(),
            false,
        );
        assert!(transport.contains("outcome is unknown"), "{transport}");
        assert!(transport.contains("does not retry"), "{transport}");
        let retried = queue_op_submit_error(
            "QUEUE_HTTP_CONFIG",
            "plane request failed after 3 idempotent POST attempts (submission outcome unknown): timeout".to_string(),
            true,
        );
        assert!(
            retried.contains("retries were already exhausted"),
            "{retried}"
        );
        let typed = queue_op_submit_error(
            "send",
            "plane API HTTP 400 [E2E]: Invalid request".to_string(),
            false,
        );
        assert_eq!(typed, "plane API HTTP 400 [E2E]: Invalid request");
    }
}
