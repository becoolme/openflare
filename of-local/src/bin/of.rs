//! `of` — standalone-mode control-plane CLI (T17).
//!
//! One binary: `init`, `serve`, and the day-2 ops (`deploy`,
//! `rollback`, `hostnames`, `secret`, `status`, `versions`, `renew`).
//! Ops talk to `of serve` over the management unix socket when it is
//! live; with serve down they open the root directly (the writer lock
//! serializes against a running serve). Secret values come from stdin
//! only — never argv (shell history / ps).

use of_local::cli::analytics::cmd_analytics;
use of_local::cli::args::{arg, has_option, is_bare_flag, num_flag, positional};
use of_local::cli::cell_ops::split_resource_option;
use of_local::cli::check::{cmd_artifact, cmd_build, cmd_check, cmd_logs};
use of_local::cli::containers::{cmd_apps, cmd_containers, reject_container_create_argv_secret};
use of_local::cli::d1::cmd_d1;
use of_local::cli::deploy::cmd_deploy;
use of_local::cli::durable_objects::cmd_durable_objects_plane;
use of_local::cli::features::cmd_features;
use of_local::cli::flagship::cmd_flagship;
use of_local::cli::host::{
    cmd_do_admin, cmd_health, cmd_metrics, cmd_probe, cmd_queue_metrics, cmd_wfop, host_status_view,
};
use of_local::cli::hyperdrive::cmd_hyperdrive;
use of_local::cli::init::{cmd_doctor, cmd_init};
use of_local::cli::k2::cmd_k2;
use of_local::cli::kv::cmd_kv;
use of_local::cli::local::{direct, root_of};
use of_local::cli::login::{cmd_login, cmd_logout, cmd_profiles, cmd_whoami};
use of_local::cli::output::{json_mode, print_error_json, print_json};
use of_local::cli::pg::cmd_pg;
use of_local::cli::plane::plane_worker_base;
use of_local::cli::queues::cmd_queues;
use of_local::cli::r2::cmd_r2;
use of_local::cli::secret::cmd_secret;
use of_local::cli::secrets_store::cmd_secrets_store;
use of_local::cli::vectorize::cmd_vectorize;
use of_local::cli::wfop::cmd_wfop_plane;
use of_local::cli::worker_lifecycle::{cmd_rollback_plane, cmd_versions_plane};
use of_local::cli::workers::{
    cmd_delete_local, cmd_delete_plane, cmd_dev, cmd_hostnames, cmd_serve, cmd_tail,
};
use of_local::cli::workflows::cmd_workflows_plane;
use of_local::{LocalError, OfLocal};
use std::process::ExitCode;

#[path = "of/strict_args.rs"]
mod strict_args;

#[cfg(test)]
#[path = "of/usage_tests.rs"]
mod usage_tests;
use strict_args::{edit_distance, normalize_cli_args, validate_strict_args};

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
  of deploy --root <dir> [--env <name>] [--secrets-file <f|->] [--var K:V]… [--name <n>] [--tag <t>] [--preview] [--config-sandbox node|worker] [--dry-run] [--yes] [--strict] [<worker_dir>]
  of deploy --url <http://host:port> --token-file <p> [same options] [<worker_dir>]
  of deploy [--profile <name>] [--site <plane-api>] [--token-file <p>]
           [--cell <id>] [--team <id>] [--json] [--yes] [--strict] [same options] [<worker_dir>]   (control plane)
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
  of features list [--scope team|instance] [--team <team-id>] [--profile <name>] [--json]
  of features impact <feature-id> [--scope team|instance] [--team <team-id>] [--profile <name>] [--json]
  of features enable|disable|reset <feature-id> [--scope team|instance] [--team <team-id>] [--profile <name>] [--json]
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
  of apps deploy [<path>] [--name <app>] [--dockerfile <path>] [--target <stage>] [--build-arg K=V]... [--port <n>]
           [--instance <preset>] [--include-secrets] [--detach] [--timeout <secs>] [--print-dockerfile] [--eject]
           [--profile <name>]   (pack, upload, build and roll out a directory; generated Dockerfile when none exists)
  of apps list [--profile <name>] [--json]
  of apps deployments <name> [--profile <name>] [--json]
  of apps logs <name> [--limit <n>] [--level <lvl>] [--q <text>] [--follow] [--profile <name>] [--json]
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
                   [--limits-steps <n>] [--script-name <worker>] [--admission-mode reject|queue] [--queue-depth-limit <n>] [--profile <name>]
  of workflows delete <workflow> --worker <name> [--profile <name>]
  of workflows stats <workflow> --worker <name> [--profile <name>] [--json]
  of workflows instances <workflow> [--profile <name>] [--json]
  of durable-objects list --worker <name> [--profile <name>] [--json]
  of durable-objects transfer --worker <name> --from-script <worker> --from <class> --to <class> [--profile <name>]
  of durable-objects rename --worker <name> --from <class> --to <class> [--profile <name>]
  of durable-objects delete --worker <name> --class <class> [--profile <name>]
  of durable-objects stats <class> [--profile <name>] [--json]
  of durable-objects instances <class> [--profile <name>] [--json]
  of durable-objects export --worker <name> --class <class> (--name <objectName>|--id <objectId>) [--output <file>] [--timeout-ms <n>] [--dry-run] [--profile <name>] [--json]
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
  of features                     list and switch installation or team features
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
        "features" => cmd_features(&args[1..]).await,
        "vectorize" => cmd_vectorize(&args[1..]).await,
        "hyperdrive" => cmd_hyperdrive(&args[1..]).await,
        "pg" => cmd_pg(&args[1..]).await,
        "k2" => cmd_k2(&args[1..]).await,
        "secrets-store" => cmd_secrets_store(&args[1..]).await,
        "apps" | "app" => cmd_apps(&args[1..]).await,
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
            && args.first().map(String::as_str) != Some("deploy")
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
        "app" => "apps",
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
    // The data plane is binding-only. Keep these commands out of the
    // supported command catalog, but explain why they cannot run.
    if parent == "vectorize"
        && matches!(
            token,
            "insert"
                | "upsert"
                | "query"
                | "get-by-ids"
                | "delete-vectors"
                | "create-metadata-index"
                | "delete-metadata-index"
                | "list-metadata-index"
        )
    {
        return format!(
            "of vectorize {token} is not available: the control plane has no Vectorize data-plane API yet; use a Worker Vectorize binding"
        );
    }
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
