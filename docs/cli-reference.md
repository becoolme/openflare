# CLI reference

The command catalog below is generated from the `of` usage table in
`of-local/src/bin/of.rs` and checked by the `cli_contract` integration test, so
a command or flag that is added to the CLI without updating this page fails
CI. The prose after the catalog covers cross-command behaviour; per-command
details live in the binding pages.

Ops talk to `of serve` over its management unix socket while it is
live; with serve down they open the root directly (the writer lock
serializes against a running serve). Secret values come from stdin only
— never argv.

`of doctor` is mode-aware. With `--root <dir>` or an existing `.of/`
directory it runs the standalone checks (workerd pin, root/key permissions,
disk, ports, facade, services, project config). Otherwise it checks the
selected control-plane profile's config file permissions, plane reachability,
and credential introspection (the same probe as `of whoami`), and prints
sign-in guidance when no profile is configured; a missing `.of/` root is not
reported as a failure in that mode.

## Machine-readable output

The catalog below has a JSON output column. A command marked `--json` accepts
that flag; a command marked `exempt:` is outside the JSON contract for now,
and the reason code is also available as `jsonExemption` on the same command
in `of __catalog --json`. The exemption table is part of the CLI contract, so
a new command without `--json` fails the contract test until it either
supports the flag or records a reason.

For a command that accepts `--json`:

- a successful invocation writes exactly one JSON document to stdout. Many
  control-plane commands are already machine-first and print that document
  without the flag; for them `--json` is an explicit no-op for scripts that
  pass it consistently.
- a failed invocation writes one JSON document to stderr instead of the plain
  `of: ...` line, and the failure is never written as text to stdout.
- `--json` after the `--` end-of-options marker is a positional value, not an
  output-mode flag.
- `r2 object get` refuses `--json` together with `--pipe` or a `-` output
  target, because those modes keep stdout as the raw object bytes.
- local `of logs --json` is JSON Lines: one JSON record per line, including
  with `--follow`. The control-plane `of logs --json` prints one snapshot
  document. This pre-existing shape is kept for compatibility.

The error shape is:

```json
{"error":{"code":"OF_FORBIDDEN","message":"missing scope workers:write","details":{"status":403}}}
```

`code` is stable for a given failure class. Plane HTTP errors propagate the
plane's error code when it has a safe shape, otherwise they use `PLANE_API`;
transport failures use `PLANE_UNREACHABLE`, typed project-config diagnostics
propagate their `OF_CONFIG_*` code and `details.field` (for example
`alias.demo-lib`), usage-prefixed command-line errors use `USAGE`, and other
client-side failures use `CLI_ERROR`. `details` is optional; plane errors
include the HTTP `status`. `message` is terminal-control sanitized and is safe
to print.

The current JSON pass covers read-only list, get, info, stats, status,
inspection and diagnostic commands. Commands that already accepted `--json`
before this pass (`artifact verify`, `build`, `check`, `deploy`, `doctor` and
`logs`) keep their existing shapes. The exemption reason codes are:

- `write-command-pending`: the command mutates state or has a dual-use
  operator action. These commands are the next JSON pass.
- `long-running`: `dev` and `serve` keep running and own the terminal.
- `interactive`: `login` drives a browser or prompt flow.
- `streaming-output`: `tail` and `containers builds logs` stream records.
- `payload-output`: `d1 export` emits a SQL payload and `metrics` emits
  Prometheus text; neither is a JSON document.

Command JSON documents are additive contracts: adding a field is compatible,
while removing, renaming, or changing the meaning of a field requires a new
flag or a versioned shape. The catalog schema version stays `1`; adding
`jsonExemption`, flags, commands, and JSON object fields is additive, and
removing a field or changing its meaning requires a schema version bump.

## Socket relocation (deep project paths)

AF_UNIX socket paths are capped at 104 bytes on macOS/BSD and 108 on
Linux. Unix sockets under the state root are runtime ephemera — IPC
endpoints, never state — so when a project lives deep enough that the
worst-case socket shape would overflow that budget, `of dev` / `of init`
move the socket-bearing trees (the host workDir, the provider listener
dir, the management socket, container-agent sockets) into a short
per-user runtime base:

```text
/tmp/of-<uid>-<hash8>/   (0700; hash of uid + canonical root)
  w/   host workDir          p/   provider listeners
  m/   management socket     c/   container-agent sockets
```

Everything that is data — objects, D1/KV/R2 storage, secrets, the
management token — stays under the root. The relocation decision is a
pure function of the canonical root path, so `of serve` (binding), the
ops commands (dialling) and the renderers all derive the same answer
with no coordination. One caveat: the runtime base lives in `/tmp`,
so analytics spool/parquet under the host workDir do not survive a
system temp cleanup — acceptable for dev and standalone-on-macOS, which
is the only place relocation triggers (production cells run at `/data`,
well inside the budget).

<!-- BEGIN OF CLI CATALOG -->
_Generated from the `of` usage table. Do not edit by hand; run_
_`cargo run -p of-local --bin of -- __catalog --markdown` and replace this block._

| Command | Flags | JSON output |
| --- | --- | --- |
| `of analytics query` | `--file <value>` `--json` `--profile <value>` `--sql <value>` `--wait-ms <value>` (default: `10000`) | `--json` |
| `of apps deploy` | `--build-arg <value>` `--detach` `--dockerfile <value>` `--eject` `--include-secrets` `--instance <value>` `--name <value>` `--port <value>` `--print-dockerfile` `--profile <value>` `--target <value>` `--timeout <value>` | exempt: `streaming-output` |
| `of apps deployments` | `--json` `--profile <value>` | `--json` |
| `of apps list` | `--json` `--profile <value>` | `--json` |
| `of apps logs` | `--follow` `--json` `--level <value>` `--limit <value>` `--profile <value>` `--q <value>` | `--json` |
| `of artifact verify` | `--json` | `--json` |
| `of build` | `--config-sandbox <node\|worker>` (default: `node`) `--env <value>` `--format <openflare-artifact>` `--json` `--name <value>` `--output <value>` `--tag <value>` `--var <value>` | `--json` |
| `of check` | `--config-sandbox <node\|worker>` (default: `node`) `--env <value>` `--json` `--tag <value>` `--var <value>` | `--json` |
| `of containers build-env delete` (destructive) | `--profile <value>` `--yes` | exempt: `write-command-pending` |
| `of containers build-env list` | `--json` `--profile <value>` | `--json` |
| `of containers build-env set` | `--profile <value>` `--secret` | exempt: `write-command-pending` |
| `of containers builds` | `--json` `--limit <value>` `--profile <value>` | `--json` |
| `of containers builds logs` | `--follow` `--profile <value>` | exempt: `streaming-output` |
| `of containers create` | `--auto-domain` `--credential <value>` `--env <value>` `--environment <value>` `--file <value>` `--image <value>` `--instance <value>` (default: `basic`) `--port <value>` `--profile <value>` `--project <value>` `--replicas <value>` `--restart-policy <always\|onFailure>` `--secret-file <value>` `--var <value>` `--volume <value>` | exempt: `write-command-pending` |
| `of containers delete` (destructive) | `--profile <value>` `--purge-volumes` `--yes` | exempt: `write-command-pending` |
| `of containers deployments` | `--json` `--profile <value>` | `--json` |
| `of containers info` | `--json` `--profile <value>` | `--json` |
| `of containers list` | `--json` `--profile <value>` | `--json` |
| `of containers logs` | `--json` `--level <value>` `--limit <value>` `--profile <value>` `--q <value>` | `--json` |
| `of containers restart` | `--profile <value>` | exempt: `write-command-pending` |
| `of containers rollback` | `--deployment <value>` `--profile <value>` | exempt: `write-command-pending` |
| `of containers source connect` | `--branch <value>` `--build-arg <value>` `--dockerfile <value>` `--installation <value>` `--profile <value>` `--repo <value>` `--root <value>` `--target <value>` | exempt: `write-command-pending` |
| `of containers source disconnect` | `--profile <value>` | exempt: `write-command-pending` |
| `of containers source show` | `--json` `--profile <value>` | `--json` |
| `of containers templates` | `--json` `--profile <value>` | `--json` |
| `of d1 create` | `--profile <value>` | exempt: `write-command-pending` |
| `of d1 delete` (destructive) | `--profile <value>` `--wait-ms <value>` (default: `10000`) `--yes` | exempt: `write-command-pending` |
| `of d1 execute` | `--command <value>` `--database-id <value>` `--file <value>` `--params <value>` `--profile <value>` `--sql <value>` `--wait-ms <value>` (default: `10000`) | exempt: `write-command-pending` |
| `of d1 export` | `--database-id <value>` `--mode <full\|schema\|data>` (default: `full`) `--output <value>` `--profile <value>` `--table <value>` `--wait-ms <value>` (default: `10000`) | exempt: `payload-output` |
| `of d1 import` (destructive) | `--database-id <value>` `--file <value>` `--format <sql\|csv>` (default: `sql`) `--null-empty` `--null-value <value>` `--profile <value>` `--table <value>` `--wait-ms <value>` (default: `10000`) `--yes` | exempt: `write-command-pending` |
| `of d1 info` | `--database-id <value>` `--json` `--profile <value>` | `--json` |
| `of d1 list` | `--json` `--profile <value>` | `--json` |
| `of d1 migrations apply` (destructive) | `--config <value>` `--database-id <value>` `--env <value>` `--file <value>` `--migration <value>` `--profile <value>` `--wait-ms <value>` (default: `10000`) `--yes` | exempt: `write-command-pending` |
| `of d1 migrations create` | `--config <value>` `--env <value>` `--profile <value>` | exempt: `write-command-pending` |
| `of d1 migrations list` | `--database-id <value>` `--json` `--profile <value>` | `--json` |
| `of d1 migrations status` | `--database-id <value>` `--json` `--profile <value>` | `--json` |
| `of d1 promote` | `--database-id <value>` `--expected-epoch <value>` `--expected-lsn <value>` `--generation <value>` `--profile <value>` `--reason <value>` `--wait-ms <value>` (default: `10000`) `--writer-addr <value>` | exempt: `write-command-pending` |
| `of d1 promotions` | `--database-id <value>` `--json` `--profile <value>` | `--json` |
| `of d1 query` | `--command <value>` `--database-id <value>` `--file <value>` `--params <value>` `--profile <value>` `--sql <value>` `--wait-ms <value>` (default: `10000`) | exempt: `write-command-pending` |
| `of d1 stats` | `--database-id <value>` `--json` `--profile <value>` | `--json` |
| `of d1 time-travel` (destructive) | `--at <value>` `--bookmark <value>` `--database-id <value>` `--dry-run` `--profile <value>` `--timestamp <value>` `--wait-ms <value>` (default: `10000`) `--yes` | exempt: `write-command-pending` |
| `of delete` (destructive) | `--name <value>` `--profile <value>` `--root <value>` `--worker <value>` `--yes` | exempt: `write-command-pending` |
| `of deploy` | `--cell <value>` `--config-sandbox <node\|worker>` (default: `node`) `--dry-run` `--env <value>` `--json` `--name <value>` `--preview` `--profile <value>` `--root <value>` `--secrets-file <value>` `--site <value>` `--strict` `--tag <value>` `--team <value>` `--token-file <value>` `--url <value>` `--var <value>` `--yes` | `--json` |
| `of dev` | `--allow-unpinned-workerd` `--env <value>` `--facade-dist <value>` `--listen <value>` `--no-color` `--no-logs` `--no-watch` `--of-host-bin <value>` `--of-provider-bin <value>` `--of-sql-bin <value>` `--root <value>` `--stub` `--test` `--var <value>` `--verbose` `--workerd <value>` | exempt: `long-running` |
| `of do-failover-fence` | `--class <value>` `--expect-epoch <value>` `--reserved-for <value>` `--root <value>` `--tenant <value>` `--worker <value>` | exempt: `write-command-pending` |
| `of do-key` | `--json` `--root <value>` | `--json` |
| `of do-migrate` | `--class <value>` `--root <value>` `--target-epoch <value>` `--tenant <value>` `--worker <value>` | exempt: `write-command-pending` |
| `of do-snapshot` | `--class <value>` `--root <value>` `--tenant <value>` `--worker <value>` | exempt: `write-command-pending` |
| `of doctor` | `--env <value>` `--json` `--root <value>` `--strict` | `--json` |
| `of durable-objects delete` (destructive) | `--class <value>` `--profile <value>` `--worker <value>` `--yes` | exempt: `write-command-pending` |
| `of durable-objects export` | `--class <value>` `--dry-run` `--id <value>` `--json` `--name <value>` `--output <value>` `--profile <value>` `--timeout-ms <value>` (default: `600000`) `--worker <value>` | `--json` |
| `of durable-objects instances` | `--json` `--profile <value>` | `--json` |
| `of durable-objects list` | `--json` `--profile <value>` `--worker <value>` | `--json` |
| `of durable-objects rename` (destructive) | `--from <value>` `--profile <value>` `--to <value>` `--worker <value>` `--yes` | exempt: `write-command-pending` |
| `of durable-objects stats` | `--json` `--profile <value>` | `--json` |
| `of durable-objects transfer` (destructive) | `--from <value>` `--from-script <value>` `--profile <value>` `--to <value>` `--worker <value>` `--yes` | exempt: `write-command-pending` |
| `of features disable` | `--json` `--profile <value>` `--scope <team\|instance>` `--team <value>` | `--json` |
| `of features enable` | `--json` `--profile <value>` `--scope <team\|instance>` `--team <value>` | `--json` |
| `of features impact` | `--json` `--profile <value>` `--scope <team\|instance>` `--team <value>` | `--json` |
| `of features list` | `--json` `--profile <value>` `--scope <team\|instance>` `--team <value>` | `--json` |
| `of features reset` | `--json` `--profile <value>` `--scope <team\|instance>` `--team <value>` | `--json` |
| `of flagship delete` (destructive) | `--profile <value>` `--yes` | exempt: `write-command-pending` |
| `of flagship get` | `--json` `--profile <value>` | `--json` |
| `of flagship list` | `--json` `--profile <value>` | `--json` |
| `of flagship publish` | `--profile <value>` | exempt: `write-command-pending` |
| `of flagship put` | `--profile <value>` | exempt: `write-command-pending` |
| `of health` | `--json` `--root <value>` | `--json` |
| `of hostnames add` | `--name <value>` `--profile <value>` `--root <value>` `--worker <value>` | exempt: `write-command-pending` |
| `of hostnames ls` | `--json` `--name <value>` `--profile <value>` `--root <value>` `--worker <value>` | `--json` |
| `of hostnames rm` (destructive) | `--name <value>` `--profile <value>` `--root <value>` `--worker <value>` `--yes` | exempt: `write-command-pending` |
| `of hyperdrive create` | `--no-caching` `--origin <value>` `--profile <value>` `--user <value>` | exempt: `write-command-pending` |
| `of hyperdrive credential` | `--profile <value>` `--user <value>` | exempt: `write-command-pending` |
| `of hyperdrive delete` (destructive) | `--profile <value>` `--yes` | exempt: `write-command-pending` |
| `of hyperdrive get` | `--json` `--profile <value>` | `--json` |
| `of hyperdrive list` | `--json` `--profile <value>` | `--json` |
| `of init` | `--cell <value>` `--container-egress-interceptor-image <value>` `--control-listen <value>` `--dev-allow-same-device-durability` `--enable-containers` `--facade-dist <value>` `--ingress-listen <value>` `--metrics-listen <value>` `--mode <capnp\|stub>` `--of-sql-addr <value>` `--of-sql-listen <value>` `--of-sql-metrics-listen <value>` `--provider-metrics-listen <value>` `--reconfigure` `--root <value>` `--tenant <value>` `--workerd <value>` | exempt: `write-command-pending` |
| `of k2 ack` | `--profile <value>` `--wait-ms <value>` (default: `10000`) `--worker <value>` | exempt: `write-command-pending` |
| `of k2 config` | `--json` `--profile <value>` `--wait-ms <value>` (default: `10000`) | `--json` |
| `of k2 configure` | `--profile <value>` `--retention-seconds <value>` `--wait-ms <value>` (default: `10000`) | exempt: `write-command-pending` |
| `of k2 consume` | `--max-records <value>` `--profile <value>` `--wait-ms <value>` (default: `10000`) `--worker <value>` | exempt: `write-command-pending` |
| `of k2 create` | `--profile <value>` | exempt: `write-command-pending` |
| `of k2 delete` (destructive) | `--profile <value>` `--wait-ms <value>` (default: `10000`) `--yes` | exempt: `write-command-pending` |
| `of k2 extend` | `--profile <value>` `--wait-ms <value>` (default: `10000`) `--worker <value>` | exempt: `write-command-pending` |
| `of k2 get` | `--json` `--profile <value>` | `--json` |
| `of k2 list` | `--json` `--profile <value>` | `--json` |
| `of k2 nack` | `--profile <value>` `--wait-ms <value>` (default: `10000`) `--worker <value>` | exempt: `write-command-pending` |
| `of k2 subscribe` | `--profile <value>` `--start-at <earliest\|latest>` `--wait-ms <value>` (default: `10000`) | exempt: `write-command-pending` |
| `of k2 subscriptions` | `--json` `--profile <value>` `--wait-ms <value>` (default: `10000`) | `--json` |
| `of k2 unsubscribe` (destructive) | `--profile <value>` `--wait-ms <value>` (default: `10000`) `--yes` | exempt: `write-command-pending` |
| `of key` | `--json` `--root <value>` | `--json` |
| `of kv bulk delete` (destructive) | `--namespace <value>` `--namespace-id <value>` `--profile <value>` `--wait-ms <value>` (default: `10000`) `--yes` | exempt: `write-command-pending` |
| `of kv bulk put` | `--namespace <value>` `--namespace-id <value>` `--profile <value>` `--wait-ms <value>` (default: `10000`) | exempt: `write-command-pending` |
| `of kv key delete` (destructive) | `--namespace <value>` `--namespace-id <value>` `--profile <value>` `--wait-ms <value>` (default: `10000`) `--yes` | exempt: `write-command-pending` |
| `of kv key get` | `--json` `--namespace <value>` `--namespace-id <value>` `--profile <value>` `--wait-ms <value>` (default: `10000`) | `--json` |
| `of kv key list` | `--cursor <value>` `--json` `--limit <value>` `--namespace <value>` `--namespace-id <value>` `--prefix <value>` `--profile <value>` `--wait-ms <value>` (default: `10000`) | `--json` |
| `of kv key put` | `--expiration <value>` `--expiration-ttl <value>` `--metadata <value>` `--namespace <value>` `--namespace-id <value>` `--path <value>` `--profile <value>` `--ttl <value>` `--wait-ms <value>` (default: `10000`) | exempt: `write-command-pending` |
| `of kv namespace create` | `--profile <value>` | exempt: `write-command-pending` |
| `of kv namespace delete` (destructive) | `--profile <value>` `--yes` | exempt: `write-command-pending` |
| `of kv namespace list` | `--json` `--profile <value>` | `--json` |
| `of login` | `--browser` `--cell <value>` `--console-url <value>` `--profile <value>` `--site <value>` `--team <value>` `--token-file <value>` `--url <value>` | exempt: `interactive` |
| `of logout` | `--profile <value>` | exempt: `write-command-pending` |
| `of logs` | `--follow` `--json` `--level <value>` `--limit <value>` (default: `100`) `--name <value>` `--profile <value>` `--root <value>` `--since <value>` `--worker <value>` | `--json` |
| `of metrics` | `--root <value>` | exempt: `payload-output` |
| `of pg create` | `--endpoint <value>` `--profile <value>` `--read-only` `--tenant-slug <value>` | exempt: `write-command-pending` |
| `of pg credential` | `--profile <value>` | exempt: `write-command-pending` |
| `of pg delete` (destructive) | `--profile <value>` `--yes` | exempt: `write-command-pending` |
| `of pg get` | `--json` `--profile <value>` | `--json` |
| `of pg list` | `--json` `--profile <value>` | `--json` |
| `of pg update` | `--endpoint <value>` `--profile <value>` `--read-only` `--read-write` `--tenant-slug <value>` | exempt: `write-command-pending` |
| `of probe` | `--dir-sockets <value>` `--file <value>` `--json` `--url <value>` | `--json` |
| `of profiles` | `--json` | `--json` |
| `of promote` | `--root <value>` `--worker <value>` | exempt: `write-command-pending` |
| `of queue-metrics` | `--json` `--queue-id <value>` `--queue-name <value>` `--root <value>` `--tenant <value>` | `--json` |
| `of queues ack` | `--file <value>` `--profile <value>` `--wait-ms <value>` (default: `10000`) | exempt: `write-command-pending` |
| `of queues consumer http add` | `--dead-letter-queue <value>` `--max-retries <value>` (default: `3`) `--message-retries <value>` `--profile <value>` `--wait-ms <value>` (default: `10000`) | exempt: `write-command-pending` |
| `of queues consumer http remove` | `--profile <value>` `--wait-ms <value>` (default: `10000`) | exempt: `write-command-pending` |
| `of queues create` | `--delivery-delay-seconds <value>` `--delivery-delay-secs <value>` `--profile <value>` | exempt: `write-command-pending` |
| `of queues delete` (destructive) | `--profile <value>` `--wait-ms <value>` (default: `10000`) `--yes` | exempt: `write-command-pending` |
| `of queues list` | `--json` `--profile <value>` | `--json` |
| `of queues pull` | `--batch-size <value>` (default: `5`) `--profile <value>` `--visibility-timeout-ms <value>` (default: `30000`) `--wait-ms <value>` (default: `10000`) | exempt: `write-command-pending` |
| `of queues send` | `--content-type <text\|json\|bytes>` (default: `text`) `--delay-secs <value>` `--file <value>` `--profile <value>` `--wait-ms <value>` (default: `10000`) | exempt: `write-command-pending` |
| `of queues stats` | `--json` `--profile <value>` | `--json` |
| `of queues update` | `--delivery-delay-seconds <value>` `--delivery-delay-secs <value>` `--profile <value>` | exempt: `write-command-pending` |
| `of r2 bucket create` | `--profile <value>` | exempt: `write-command-pending` |
| `of r2 bucket delete` (destructive) | `--profile <value>` `--wait-ms <value>` (default: `10000`) `--yes` | exempt: `write-command-pending` |
| `of r2 bucket list` | `--json` `--profile <value>` | `--json` |
| `of r2 object delete` (destructive) | `--bucket <value>` `--profile <value>` `--wait-ms <value>` (default: `10000`) `--yes` | exempt: `write-command-pending` |
| `of r2 object get` | `--bucket <value>` `--file <value>` `--json` `--output <value>` `--pipe` `--profile <value>` `--wait-ms <value>` (default: `10000`) | `--json` |
| `of r2 object head` | `--bucket <value>` `--json` `--profile <value>` `--wait-ms <value>` (default: `10000`) | `--json` |
| `of r2 object list` | `--bucket <value>` `--cursor <value>` `--delimiter <value>` `--json` `--limit <value>` `--prefix <value>` `--profile <value>` `--wait-ms <value>` (default: `10000`) | `--json` |
| `of r2 object put` | `--bucket <value>` `--content-type <value>` `--file <value>` `--metadata <value>` `--pipe` `--profile <value>` `--wait-ms <value>` (default: `10000`) | exempt: `write-command-pending` |
| `of renew` | `--root <value>` | exempt: `write-command-pending` |
| `of rollback` | `--name <value>` `--profile <value>` `--root <value>` `--worker <value>` | exempt: `write-command-pending` |
| `of secret bulk` | `--format <json\|dotenv>` `--name <value>` `--profile <value>` `--worker <value>` | exempt: `write-command-pending` |
| `of secret ls` | `--json` `--name <value>` `--profile <value>` `--root <value>` `--worker <value>` | `--json` |
| `of secret put` | `--name <value>` `--profile <value>` `--root <value>` `--worker <value>` | exempt: `write-command-pending` |
| `of secret rm` (destructive) | `--name <value>` `--profile <value>` `--root <value>` `--worker <value>` `--yes` | exempt: `write-command-pending` |
| `of secrets-store delete` (destructive) | `--profile <value>` `--yes` | exempt: `write-command-pending` |
| `of secrets-store list` | `--json` `--profile <value>` | `--json` |
| `of secrets-store publish` | `--profile <value>` | exempt: `write-command-pending` |
| `of secrets-store put` | `--profile <value>` | exempt: `write-command-pending` |
| `of serve` | `--mgmt-tcp-listen <value>` `--mgmt-tcp-token-file <value>` `--of-host-bin <value>` `--of-provider-bin <value>` `--of-sql-bin <value>` `--root <value>` `--supervise` | exempt: `long-running` |
| `of status` | `--json` `--name <value>` `--profile <value>` `--root <value>` `--worker <value>` | `--json` |
| `of tail` | `--format <json\|pretty>` `--level <value>` `--profile <value>` `--search <value>` `--status <value>` | exempt: `streaming-output` |
| `of upgrade` | `--check` `--force` | exempt: `write-command-pending` |
| `of vectorize create` | `--dimensions <value>` `--metric <cosine\|euclidean\|dot-product>` `--profile <value>` | exempt: `write-command-pending` |
| `of vectorize delete` (destructive) | `--profile <value>` `--wait-ms <value>` (default: `10000`) `--yes` | exempt: `write-command-pending` |
| `of vectorize list` | `--json` `--profile <value>` | `--json` |
| `of versions` | `--json` `--root <value>` | `--json` |
| `of versions list` | `--json` `--name <value>` `--profile <value>` `--root <value>` `--worker <value>` | `--json` |
| `of versions prune` (destructive) | `--dry-run` `--max-age-days <value>` `--max-count <value>` `--root <value>` `--yes` | exempt: `write-command-pending` |
| `of versions retention` | `--auto` `--max-age-days <value>` `--max-count <value>` `--no-auto` `--root <value>` | exempt: `write-command-pending` |
| `of versions share` | `--root <value>` `--ttl-seconds <value>` (default: `86400`) `--worker <value>` | exempt: `write-command-pending` |
| `of wfop` | `--action <value>` `--event-type <value>` `--instance <value>` `--op <value>` `--params <value>` `--payload <value>` `--profile <value>` `--root <value>` `--tenant <value>` `--worker <value>` `--workflow <value>` | exempt: `write-command-pending` |
| `of whoami` | `--json` `--profile <value>` | `--json` |
| `of worker-id` | `--json` `--root <value>` | `--json` |
| `of workflows` | `--json` `--root <value>` | `--json` |
| `of workflows delete` (destructive) | `--profile <value>` `--worker <value>` `--yes` | exempt: `write-command-pending` |
| `of workflows instances` | `--json` `--profile <value>` | `--json` |
| `of workflows list` | `--json` `--profile <value>` `--worker <value>` | `--json` |
| `of workflows stats` | `--json` `--profile <value>` `--worker <value>` | `--json` |
| `of workflows upsert` | `--admission-mode <reject\|queue>` `--binding <value>` `--class-name <value>` `--limits-steps <value>` `--profile <value>` `--queue-depth-limit <value>` `--script-name <value>` `--worker <value>` | exempt: `write-command-pending` |
<!-- END OF CLI CATALOG -->

## Control-plane login and profiles

Every control-plane command resolves its target site and credential from
a login profile. `of login` creates one:

```sh
of login                                   # http://127.0.0.1:8787 (local all-in-one)
of login --site https://plane.example.com  # a self-hosted plane
of login --browser --console-url https://console.example.com
of login --browser --console-url https://console.example.com --url https://api.example.com
```

`--site` and `--url` are the same flag; `OF_PLANE_URL` is the env
fallback and `http://127.0.0.1:8787` the default. For `--browser` login,
when neither `--url` nor `OF_PLANE_URL` is set, the plane API defaults to
the console origin (`--console-url` or `OF_CONSOLE_URL`), since the console
and the plane API usually share one origin; pass `--url` when the console
is hosted apart from the plane API. The CLI prints the resolved plane URL
and checks its `/healthz` before opening the browser. Plain HTTP is accepted
for loopback targets only — remote sites must be HTTPS (or reached
through an SSH/TLS tunnel exposed on loopback), so bearer credentials
never cross a network boundary in plaintext. Three ways to authenticate:

- **Paste a key** (interactive default): the hidden-input prompt never
  echoes the secret to scrollback. Operators can paste either the
  plane's master admin token or a scoped API key — the plane's native
  credential kind, prefixed `ofk_`. Keys are minted in the console, or
  master-only through `POST /api/v1/api-keys`:

  ```sh
  curl -X POST https://plane.example.com/api/v1/api-keys \
    -H "authorization: Bearer $PLANE_ADMIN_TOKEN" \
    -H 'content-type: application/json' \
    -d '{"label":"deploy-ci","scopes":["workers:write"]}'
  ```

  The key plaintext is returned once, at creation.
- **`--token-file <path>`** or piped **stdin** for non-interactive use.
  Token files must be regular files owned by the effective user with mode
  `0600`; a symlink leaf is rejected.
- **`of login --browser`** opens the console approval page (loopback +
  PKCE, like `wrangler login`). Approval mints a revocable `ofk_` key
  with `*` scope and a 90-day expiry; the CLI never sees the master
  token.

Login verifies the credential against the plane before writing anything
and discovers the default cell/team context (`--cell`/`--team` pick them
explicitly; a missing team is created on first use — cells never are).
Credentials are verified through the plane's identity endpoint, so even
a narrowly scoped key that cannot enumerate anything is still checked:
scoped keys without `cells:read`/`teams:read` cannot auto-discover, but
explicit `--cell`/`--team` are accepted with an unverified-context
warning. Login with a rejected credential exits non-zero and writes no
profile.

Profiles are stored in `config.json` under `OF_CONFIG_HOME` or, by
default, `$XDG_CONFIG_HOME/openflare` (`~/.config/openflare`). The file
is always written atomically with mode `0600` inside an owner-only
directory; concurrent CLI processes serialize updates with an advisory
lock. `--profile <name>` selects among stored profiles and
`OF_PROFILE` is its env form; precedence is flag > env > the current
profile (which is the profile you most recently logged in with).
`of profiles` lists what is stored, `of logout` drops one profile.

`of whoami` verifies the stored credential against the plane and reports
the outcome as JSON: the credential kind (`master-token`, `member`,
`api-key` or `worker-token`), `valid`, the plane-reported identity
login when introspection is available, and the visible cells. Against
planes with scoped-key introspection (openflare-control#228), an API-key
credential additionally renders its own key row as the plane reports it —
`label`, `scopes`, `createdAt`, `lastUsedAt` and `expiresAt`, the latter
with a relative `expiresIn` rendering like `in 89 days` (null when the
key never expires). Honest limits: older planes refuse key introspection
with 403, and whoami then reports `introspection: "denied"` with no key
object — which still proves the credential valid. Expired or revoked keys
fail authentication outright, so an introspected expiry always lies in
the future. An unreachable plane or a rejected credential exits non-zero.

Once logged in, every control-plane command — `of deploy`, `of secret`,
`of kv`/`r2`/`d1`/`queues` and the rest — uses the selected profile.
One-off overrides still win: `of deploy --root <dir>` stays standalone
and `of deploy --url <mgmt> --token-file <p>` keeps its standalone
remote meaning.

## Control-plane features

`of features` reads and switches entries of the control plane's feature
registry (optional products such as Apps or Browser Run, and hideable core
primitives such as Queues, Hyperdrive, Workflows, Durable Objects, R2 public
access and D1 time travel). Hiding a feature removes its console navigation,
pages, management API routes and feature-owned background work; it never
stops deployed Workers or deletes existing resources.

```sh
of features list                          # the profile's team
of features list --scope instance         # the installation (master admin token)
of features impact queues                 # what turning it off would affect
of features disable queues --team team-a  # hide Queues for one team
of features reset queues --team team-a    # follow the installation again
of features enable browserRun --scope instance   # installation-only feature
```

- **Scope.** The default scope is the team of the selected profile;
  `--team <team-id>` names another team. `--scope instance` targets the
  installation and cannot be combined with `--team`.
- **Who can write.** Installation writes need the master admin token. Team
  writes need the team owner role with the member credential, or the master
  admin token; personal member API keys are refused. Other team members see
  only each feature's on/off state, and `list` shows the narrower view.
- **Instance ceiling.** A team can turn off a feature the installation
  allows. It can opt into a beta or labs feature only when the installation
  has turned it on; the installation turning a feature off always wins, and
  the plane answers `OF_FEATURE_UNAVAILABLE`.
- **Compare-and-swap.** Each write reads the feature's current revision and
  sends it back. A concurrent change answers `OF_FEATURE_CONFLICT` and nothing
  is written; run the command again.
- **Step-up.** When the installation's step-up policy protects
  `teams.features.update` or `system.features.update`, a member credential
  cannot complete the second-factor check from the CLI; change the feature in
  the console instead.
- **Team-scoped features.** Only features registered with the team scope
  (today the six core primitives above) appear in a team list and accept team
  writes; every other feature is installation-only.
- `reset` clears the override (`enabled: null`), so the feature follows its
  registry default again; inside a team that applies only while the
  installation has the feature on. `--json` prints the plane's response
  unchanged.

## Control-plane deploy target resolution

`of deploy` chooses its mode before it reads any profile credential:

1. `--root <dir>` is the standalone local/management-socket deploy.
2. `--url <mgmt> --token-file <p>` is the older standalone remote
   management endpoint. For compatibility, deploy's `--url` is **not** a
   control-plane URL override and is mutually exclusive with the plane
   target flags below.
3. Otherwise the deploy is a control-plane deploy.

For a control-plane deploy, the profile is selected as usual:
`--profile <name>` beats `OF_PROFILE`, which beats the current profile
written by the most recent login. The individual target fields then use
this order:

| Field | Explicit override | Profile default |
| --- | --- | --- |
| Plane API origin | `--site <url>` | `url` |
| Bearer credential | `--token-file <path>` (same token-file rules as login) | `token` |
| Cell | `--cell <id>` | `cellId` |
| Team | `--team <id>` | `teamId` |

Explicit flags win field-by-field; login-time `cellId`/`teamId` are only
defaults. There is no positional cell/team argument for deploy. A fully
explicit CI invocation may omit the profile store entirely:

```sh
of deploy --site https://plane.example.com --token-file /run/secrets/of-plane-key \
  --cell prod --team checkout ./worker
```

If neither the selected profile nor explicit flags provide a complete
target, deploy exits before network I/O. The error names the missing
flags and says to run `of login` first (or select an existing profile);
it never guesses a local plane or silently falls back to standalone
mode. A named profile that does not exist is likewise fatal, even when
other explicit fields are present, because ignoring an explicit selection
could deploy to the wrong target.

Deploy authentication and authorization errors are distinct:

- HTTP 401 means the plane rejected the credential (wrong, revoked, or
  expired). Re-run `of login` or mint a fresh scoped API key.
- HTTP 403 means the credential was authenticated but lacks a required
  scope. The plane's message names the scope. A minimal worker deploy
  needs `workers:read` and `workers:write`; resource bindings also need
  the matching resource read scopes, and asset uploads need `assets`
  write access.
- A transport failure reports the configured target site and asks you to
  check the site/network before retrying.

Credential values are never printed in these errors. Plane token files
use the plane token format (32-256 printable ASCII characters). The file
type, ownership, mode and symlink rules are the same for both token
kinds; the 64-hex token rule applies only to the standalone `--url`
management endpoint.

Control-plane `status --worker` returns the plane worker detail document, including worker metadata, active version, versions, vars keys/values, secret keys, and hostnames. Secret values are never included.

Control-plane `delete` deletes the worker through the plane and publishes the cell so traffic stops converging to it. The plane rejects deletion when the worker is still referenced as a tail consumer, workflow target, or Durable Object transfer source.

Standalone `delete --root <dir> --worker <name>` deletes the worker from the local root: it stops being served and the signed desired document tombstones every Durable Object class key any of its versions ever served, so the host sweep purges exactly those storage directories. This is the purge path after renaming a standalone worker (deploying under a new name mints a new worker id and fresh class keys; the old name's directories are otherwise orphaned forever). It fails closed when the worker does not exist or another worker still references it.

Control-plane `logs` returns the bounded plane log snapshot for one worker. By default it prints one compact human-readable line per record — the same shape as `of tail` pretty output (`YYYY-MM-DDTHH:MM:SS.mmm+HH:MM LEVEL message`, local time with a numeric UTC offset, so a copied line stays unambiguous across midnight and timezones) — and `--json` reproduces the snapshot document as pretty-printed JSON, matching the local-mode flag semantics. `--follow`, `--since`, and `--level` are not supported yet because the plane exposes query snapshots rather than a streaming tail API. `of tail --format pretty` uses the same timestamp shape; `--format json` forwards the plane payload per line (with terminal control bytes escaped).

Control-plane KV key operations are synchronous CLI views over asynchronous
plane cell ops. `put` accepts an inline value, `--path <file>`, `--path -`, or
stdin when neither is present; stdin and file input are preserved exactly and
must be UTF-8. Control-plane ops are limited to 1 MiB values even though the
runtime binding path supports larger values, and the current plane admin API
caps each serialized JSON op request at 1 MiB. Output is the terminal op result
as JSON on every KV command. `--json` is accepted as an explicit machine-output
opt-in for wrangler-style scripts; because `of` control-plane output is already
machine-first JSON, it is deliberately a no-op rather than a mode switch.
`get` includes the plane's UTF-8 `value` view and the lossless `valueBase64`
field, so binary values written out-of-band are never corrupted in JSON output.
`--namespace` resolves a unique title or id and fails closed on ambiguity;
`--namespace-id` uses the server-minted 26-character lowercase id directly.
The CLI waits up to `--wait-ms` (default 10000, maximum 30000). A timeout or a
post-submit polling failure means the op outcome is unknown and a write may
still complete later; it is never reported as success. `expirationTtl` (or the
wrangler alias `--ttl`) must be at least 60 seconds and is mutually exclusive
with absolute `expiration`.

KV arguments are strict: unknown, duplicated, valueless, or action-irrelevant
options are errors instead of being silently ignored. `--` ends option parsing
so keys and values beginning with hyphens can be written or read. Wrangler's
`--binding`, preview/local, and worker-config update flags are deliberately not
supported: these commands operate on the selected remote control-plane
cell/team context, not on a local wrangler project binding. OpenFlare likewise
uses direct title/id resolution rather than Cloudflare account binding lookup.
Destructive commands (deletes, removes, renames/transfers, non-dry-run
`versions prune`, `d1 time-travel`, `d1 import`, and `d1 migrations apply`)
require explicit confirmation with `--yes` when stdin is not a terminal or
when `--json` is set. On an interactive terminal the CLI asks for `yes`
instead. `--yes` is rejected on non-destructive commands, and the read-only
`--dry-run` forms of prune and time-travel do not require it. There is no
`--force`/`--skip-confirmation` alias.

Namespace catalog output keeps the plane's stable snake_case rows inside
`{"namespaces": [...]}` rather than Cloudflare's `{id,title}` array. Creating
an already-existing `(team, cell, title)` namespace is idempotent and returns
the existing row; Cloudflare rejects duplicates. This is deliberate because
Git-backed deploys and automation retry resource creation safely. Namespace
rename/update/get and bulk-get are not currently exposed because the plane has
no corresponding mutation/op; do not emulate rename by delete/create (that
would destroy data). Wrangler's binary `base64` bulk input is rejected
honestly: the plane KV op API currently accepts UTF-8 text values, not
arbitrary binary payloads.

Control-plane KV bulk operations read a JSON array from a file or stdin. Bulk
put accepts 1-1000 objects with string `key`/`value` plus optional expiration
and metadata fields. Both the plane-native `expirationTtl` and wrangler's
`expiration_ttl` spellings are accepted, but not together; `base64:false` is
accepted and ignored, while `base64:true` is unsupported. Each value is at
most 1 MiB and aggregate decoded values are at most 8 MiB at the cell
op-channel boundary. Bulk delete accepts 1-1000 key strings or one-field
objects using either wrangler's `name` or the plane-native `key`.
Duplicate keys are rejected before submission. Successful results are
`{ "stored": n }` and `{ "deleted": n }`. Batches are validated as a whole
before writes start, but they are not atomic once backend writes begin; a late
backend failure or timeout can leave a partial batch. Inputs above 1000 entries
are rejected rather than split across independent ops because partial success
would be ambiguous.

Scoped API-key behavior follows the post-openflare-control#216 kind-aware
plane contract. Namespace list needs `kv:read`; namespace create/delete needs
`kv:write`. Data-op submission is authorized by op kind: `KV_GET` and
`KV_LIST` need `kv:read`, while `KV_PUT`, `KV_DELETE`, `KV_BULK_PUT`, and
`KV_BULK_DELETE` need `kv:write`. Waiting through the unified op endpoint is
authorized by that same originating operation scope; `cells:read` is no longer
part of KV data polling. A credential that resolves namespaces by name still
needs `kv:read` for catalog lookup in addition to any write scope. Plane 403s
name the exact missing scope.

Control-plane R2 object operations use the same bounded cell-op waiting model.
`put` accepts a small inline text body, `--file <path>`, `--file -`, `--pipe`,
or stdin when neither is present. File and stdin bodies are byte-oriented:
they are read as bytes, base64-encoded locally for the plane op channel, and
never coerced through UTF-8. The cell-side inline object limit is 4 MiB,
much lower than the runtime binding multipart ceiling. The R2 object-op plane
route is not the default 1 MiB JSON endpoint: it accepts a 6 MiB serialized
JSON op request, deliberately large enough for the about 5.6 MiB base64 form
of a 4 MiB object. A body over 4 MiB is rejected before submission with a
size error rather than being truncated or split. `--metadata` must be a JSON
object whose values are strings and whose serialized form is at most 4096
bytes.

R2 object keys may be supplied either in the original OpenFlare form
`<key> --bucket <name>` or in wrangler's object-path form `<bucket>/<key>`.
`--` ends option parsing, so keys and inline bodies beginning with hyphens are
representable. Arguments are strict: unknown, duplicated, valueless,
action-irrelevant, and extra positional arguments fail before network I/O.
`get` accepts `--output <path|->`; wrangler's `--file <path>` destination and
`--pipe` stdout mode are aliases. Without an output option, `get` prints the
terminal JSON result including lossless `bodyBase64` plus the plane's UTF-8
`body` preview. The preview is not a byte-faithful representation of binary
objects; `bodyBase64`, `--output`, or `--pipe` is the byte-preserving path.
With `--output <path>` the exact decoded bytes are written atomically with
mode 0600 and body fields are omitted from the JSON. `--output -` and `--pipe`
write only raw bytes to stdout. `delete` accepts up to 1000 distinct keys in
one command; duplicates are rejected before submission.

`R2_PUT` submission is retried at most three times for connect, timeout,
rate-limit, and gateway-style failures. Replaying the exact same object bytes
and metadata is state-idempotent in R2. If all attempts fail, the error says
the submission outcome is unknown because an early attempt may still have
reached the plane; success after a retry is authoritative. Polling remains
bounded by `--wait-ms` (default 10000, maximum 30000), and a still-pending op
is never reported as success.

The current control-plane op contract carries `contentType` and custom string
metadata only. Wrangler's other HTTP metadata options
(`--content-disposition`, `--content-encoding`, `--content-language`,
`--cache-control`, `--expires`), storage-class/jurisdiction flags, local or
preview modes, and object checksums such as content MD5 are not silently
dropped or emulated; they are unsupported until the plane op schema carries
those semantics. Unknown options therefore fail closed. `object list` and
`object head` are plane-native machine operations rather than current wrangler
subcommands. Bucket list/create/delete operate in the selected team and cell.
Creating an already-existing same-team bucket is idempotent plane behavior.
Deleting a proxy-backed bucket can return an asynchronous detach op; the CLI
waits for it with the same `--wait-ms` bounded outcome rules.

Scoped API-key behavior follows the post-openflare-control#216 kind-aware
plane contract. Bucket list needs `r2:read`; bucket create/delete needs
`r2:write`. Object-op submission is authorized by op kind: `R2_LIST`,
`R2_HEAD`, `R2_GET`, and `R2_STATS` need `r2:read`, while `R2_PUT`,
`R2_DELETE`, `R2_PROXY_PROBE`, and `R2_PROXY_DETACH` need `r2:write`. Waiting
through the unified op endpoint uses the originating operation's scope;
`cells:read` is not required for object-op polling. Name resolution itself is
a catalog read, so a practical object credential commonly carries `r2:read`
plus `r2:write` only when it mutates objects. Plane 403s name the exact
missing scope.

Control-plane D1 `query` (also spelled `execute` for wrangler compatibility),
`migrations apply`, `promote`, and `time-travel` are asynchronous ops with the
same bounded `--wait-ms` semantics. `promotions`, `stats`, `info`,
`migrations list`, and `migrations status` are direct reads. Arguments are
strict for every D1 action: unknown, duplicated, valueless, action-irrelevant,
and extra positional arguments fail before network I/O; `--migration` is the
one intentionally repeatable option, and POSIX `--` ends option parsing.

Query SQL comes from `--sql`, wrangler-compatible `--command`, `--file`, or
stdin and is limited to 102400 UTF-16 code units, matching the plane schema.
`--params` is a JSON array with at most 100 values. Values use the cell's D1
wire encoding exactly: null, JSON numbers, strings, or arrays of integer bytes
0-255 (a blob). Booleans, objects, nested/non-byte arrays, and oversized SQL or
serialized requests are rejected before an op is submitted; the plane's default
JSON body cap is 1 MiB. The SQL batch executes in order inside one engine
transaction and rolls back as a whole on the first statement failure; explicit
transaction-control statements are rejected by the engine. A typed SQL or
storage error is not hidden behind success output: the CLI exits nonzero and
prints the cell's error text and wire code when present. Successful statements
can still produce a result too large for the cell-op transport: the executor
bounds one engine response at 192 KiB and represents anything larger as the
explicit machine-readable `{ "truncated": true, "bytes": n }` marker rather
than fake rows. Narrow the query when complete rows are required; because the
op itself is DONE, write side effects in that batch have already committed.

Migrations accept either a JSON array file/stdin (`--file <json|->`) or
repeated `--migration <name=path>` entries. Explicit input order is execution
order. A submission contains 1-512 distinct migrations; migration names are
1-200 bytes because the cell enforces that byte cap, and each SQL body is at
most 262144 UTF-16 code units. The complete serialized request must also fit
the plane's 1 MiB JSON body cap. Without explicit input, `migrations apply`
uses the database's local wrangler migration config (`--config`, `--env`):
`migrations_dir` defaults to `migrations`, `migrations_pattern` may select
nested layouts, migration names are paths relative to `migrations_dir`, and
ordering follows the numeric-prefix path comparator mirrored by the plane.
Whitespace-only discovered files are ignored; a discovery result with no
migrations is a local NOOP and submits no op.

Migration application is ordered but **not atomic across migrations**. Each
migration is its own SQLite transaction, and a failure stops the batch after
committing any prior migrations. The plane ledgers only the reported committed
prefix, including prefixes carried by FAILED acks; undeclared or out-of-order
reported names are dropped fail-closed. The CLI therefore prints the committed
migration prefix when a migration op fails. Retrying submits only the
unapplied suffix, while retrying an identical still-pending submission reuses
the same plane op; that documented plane behavior makes migration submission
safe for bounded transport retries. `migrations list` in OpenFlare is a
plane-ledger inspection API, not wrangler's local-unapplied-files report;
`migrations status` additionally exposes pending plane ops. `migrations create
<database-or-binding> <message>` is local scaffolding: it creates the
configured directory when missing, chooses the highest matching numeric prefix
plus one, writes a top-level numbered `.sql` file, and fails closed if a
custom nested `migrations_pattern` would not pick that file up.

Wrangler features outside the plane contract are deliberately absent rather
than emulated: experimental `d1 insights`, local/preview database
modes, create `--location`/`--jurisdiction`/config-rewriting flags, and prompt
shortcuts are unsupported and fail as unknown options. OpenFlare's time-travel
surface is plane-native (`of d1 time-travel <db> --at <unix-ms>|--bookmark
<bm>`) rather than wrangler's `time-travel info|restore` subcommands; the
input timestamp spelling itself is wrangler-compatible through `--timestamp`.

`export`/`import` are the plane-native bulk transfer surface (wrangler's
export shape differs; the format itself is the standard SQLite dump). Export
streams a consistent snapshot of the database — or a `--table` subset — as a
SQL script loadable with any SQLite tooling: `--mode schema` emits only DDL,
`--mode data` only INSERTs, and the default `full` round-trips both. Without
`--output` the script goes to stdout; with `--output <path>` the bytes are
written atomically after a sha256 verification against what the cell
generated, so a torn download never lands on disk. Import applies a script in
ONE transaction — either every statement lands or the database is untouched —
bounded by the 256 MiB transfer cap, with foreign keys deferred to commit so
dumps containing FK cycles round-trip cleanly. `--file -` reads the script
from stdin. Both directions are digest-verified end to end, imports are
idempotent under redelivery, and export reads are snapshot-isolated so writers
keep working while the dump is generated. Like every asynchronous D1
operation both are authorized as `d1:write` — export in particular reads every
row in the database, so a read-scoped credential must never suffice.

`promote` requires `--expected-epoch` and `--expected-lsn` together when either
is supplied; both must be positive JSON safe integers. `--generation` must be
the exact lowercase `gen-<16 hex>-<16 hex>.sqlite` form and is checked by the
follower before promotion. `--writer-addr` is validated as an http(s) URL and
is used by the plane as writer-catalog metadata; `--reason` is audit metadata,
not SQL or runtime input. Promotion remains a single asynchronous operation:
a CAS mismatch, busy follower, expired op, or timeout is surfaced as an error
rather than treated as success. Non-dry-run `time-travel` rewrites the current
database lineage to the selected point; `--dry-run` is metadata-only validation
and resolution. Exactly one of `--at <unix-ms>`, wrangler-compatible `--timestamp
<unix-s|rfc3339>`, or `--bookmark <bookmark>` is required.

Scoped API-key behavior follows the post-openflare-control#216 plane
contract. Database list needs `d1:read`; database create/delete needs
`d1:write`. All asynchronous D1 execution-channel operations — including
read-only SQL, migrations, promotion, and time-travel — are authorized as
`d1:write` because the channel cannot prove a SQL string is read-only before
execution. Waiting through the unified op endpoint uses that originating
operation scope; `cells:read` is not required for D1 op polling. Name
resolution is a catalog read, so a practical data credential normally carries
`d1:read` plus `d1:write` when it executes or mutates. Plane 403s name the
exact missing scope.

Control-plane queue management follows the wrangler resource shape:
`queues list`, `queues create`, `queues delete`, and `queues update` cover the
wrangler queue-management surface. `create` accepts
`--delivery-delay-seconds`; wrangler's `--delivery-delay-secs` spelling is an
alias, and the aliases are mutually exclusive. Delivery delay is an integer
0-86400 seconds. Create is plane-idempotent for an existing same-team name.
`update` is a direct PATCH and requires one delivery-delay option. Queue ids
are random per incarnation: after a completed purge, recreating the same name
does not reuse the old physical queue id. Wrangler's `--jurisdiction`
create/update option is outside the current OpenFlare plane schema and fails
as an unknown option rather than being silently dropped.
The equivalent retention setting is supported by the plane API, but
`--message-retention-period-secs` is not part of this CLI's queue create/update
surface, so it likewise fails as an unknown option rather than being silently
dropped. The runtime retention range is no longer fixed at four days;
control-plane retention mutation is gated on the cell's `queueMessageRetention`
capability. Wrangler's
Worker-consumer `queues consumer add|remove <queue> <script>` management
commands are likewise not plane-native CLI operations here: OpenFlare deploy
treats the declared consumer set in worker configuration as authoritative.
Wrangler's `queues info` and `queues consumer http list` inspection commands
likewise have no separate plane read API; use `queues list` for catalog fields
and `queues stats` for the live snapshot. Wrangler HTTP-consumer `--batch-size`
and `--visibility-timeout-secs` are per-pull settings in this plane rather than
stored consumer configuration, and `--retry-delay-secs` is represented by the
delay on each retry acknowledgement; those create-time flags therefore fail as
unknown options instead of being silently dropped. Wrangler's consumer-list,
pause/resume-delivery, purge, and subscription-management commands also have no
corresponding OpenFlare plane operation and are deliberately absent rather than
emulated. The `consumer http` commands below are the pull-consumer surface.

Wrangler does not expose CLI commands for publishing to or pulling from a
queue, so `queues send`, `queues pull`, and `queues ack` are deliberately
plane-native machine operations rather than hidden wrangler emulation.
`queues stats` is also plane-native and is a direct read of the cell-reported
snapshot (`backlog`, `visible`, `inFlight`, `delayed`, `deadLetterDepth`,
`oldestMessageAgeMs`, producer/consumer counts, and `delivered: null`). It is
not a synchronous scan of the queue database.

`queues send` publishes one UTF-8 message through an async `QUEUE_SEND` cell
op and prints the terminal `{ "sent": 1 }` result. Input comes from the inline
body, `--file <path>`, `--file -`, or stdin when neither is present. POSIX
`--` makes a hyphen-leading inline body explicit. The cell's end-to-end
single-message limit is decimal 128000 bytes; because the op-channel contract
is UTF-8 text, non-UTF-8 input and bodies over 128000 bytes are rejected
before submission rather than corrupted. `--content-type` is `text`, `json`,
or `bytes`; `json` is syntax-checked locally. The internal `v8` content type
is not accepted because it is not JSON-serializable through this plane API.
`--delay-secs` is 0-86400. `QUEUE_SEND` execution is idempotent when the same
plane op is redelivered because message ids are deterministic within that op,
but a fresh CLI submission is a new op id. Therefore the CLI does **not**
blindly retry send submission after an ambiguous transport failure: retrying
could duplicate a user-level message. The error says that the outcome is
unknown and names the transport failure instead of implying either success or
safe retry.

`queues consumer http add` configures the plane-native HTTP pull consumer.
`--max-retries` is 0-100 and defaults to 3; wrangler's `--message-retries`
spelling is an exact alias and the two are mutually exclusive.
`--dead-letter-queue` names a queue in the same team and cell and may name a
queue that does not exist yet (the plane creates its catalog row while
configuring the consumer). The plane rejects a source queue as its own dead-letter queue and rejects enabling HTTP
pull while an active Worker consumer consumes the same queue. Removal uses
`queues consumer http remove`; retry/DLQ options are not meaningful for
removal and are rejected before network I/O. Consumer configuration is a
desired-state async `QUEUE_HTTP_CONFIG` op. Replaying the identical desired
state is safe, so bounded transport retry is permitted for that submission.

`queues pull` requires HTTP pull to be enabled. `--batch-size` is 1-100 and
defaults to 5; `--visibility-timeout-ms` is 1-43200000 (12 hours) and defaults
to 30000. Pull is a mutation even though it returns messages: successful
`QUEUE_PULL` leases the returned messages for the visibility timeout. If the
caller crashes after a successful pull and before acknowledgement, those
messages become visible again only after the lease expires. A transport
failure after submission is ambiguous because the plane may already have
leased messages, so pull submission is not blindly retried client-side.

`queues ack` requires `--file <json|->`. The JSON object may contain `acks`
and `retries` arrays; missing arrays are normalized to empty arrays, unknown
top-level and receipt fields are rejected, each array has at most 100 entries,
and each receipt carries a string `lease_id` of 1-512 UTF-16 code units.
Retry receipts may include integer `delay_seconds` 0-86400. Lease receipts are
settlement guards: a receipt can settle only the delivery it currently owns.
After expiry the same receipt may still settle if no successor has claimed the
message, but once a successor receives a new lease the old receipt matches zero
rows rather than deleting or delaying that later delivery. Settlement is
therefore count-based rather than all-or-nothing success; inspect the terminal
`{ "ackCount": n, "retryCount": n }` result when exact settlement matters.

All queue arguments are strict: unknown, duplicated, valueless,
action-irrelevant, and extra positional arguments fail before plane context or
network I/O; `--` ends option parsing. Async queue ops use bounded `--wait-ms`
polling (default 10000, maximum 30000). PENDING/timeout is never reported as
success, FAILED preserves the cell error, and typed plane errors are distinct
from transport ambiguity. Scoped API-key behavior follows the
post-openflare-control#216 plane contract: queue list/stats reads need
`queues:read`; all four async queue op kinds (`QUEUE_SEND`, `QUEUE_PULL`,
`QUEUE_ACK`, and `QUEUE_HTTP_CONFIG`) need `queues:write` because each mutates
or leases state. Polling uses the originating op's `queues:write` scope, not
`cells:read`. Resolving a queue name requires the catalog read as well as the
operation scope.

Control-plane `d1 delete` and `queues delete` use the same purge lifecycle as
K2: referenced resources return 409; unreferenced resources submit an async
kind-scoped of-sql `DROP` op, wait a bounded time for completion, reject new
version references while pending, and mint a fresh random id when the name is
re-created after completion. A wait timeout means the outcome is unknown, not
failure; repeating the delete command is the recovery path.

Control-plane deploy resolves explicit KV namespace titles or ids, R2 bucket
names, and D1 database names or ids literally. When wrangler omits a KV `id`,
an R2 `bucket_name`, or a D1 `database_id`, packing carries the omission
explicitly and deploy provisions or reuses a deterministic collision-resistant
resource: its normalized `<worker>-<binding>` prefix carries a stable digest of
the exact worker/binding pair, so case, separator, boundary, and truncation
differences do not share storage. Because R2 bucket names are globally unique
across teams in the plane, a newly generated R2 bucket digest also covers the
cell and team; older R2 buckets created with the unscoped worker/binding digest
are still inherited or reused. A resource that merely has the binding's
name is never used as a substitute. Redeploys keep a resource already bound by
the worker when it is the legacy or current automatic target. If an ambiguous
legacy target is shared by another colliding automatic binding, deploy fails
during read-only planning, before any resource is created or bound, and
requires an explicit target. Explicitly naming the same
resource remains supported. An explicit target that does not exist fails
before worker/version creation, even when it equals the binding name.

Control-plane deploy translates `queues.consumers` / `[[queueConsumers]]` by
resolving queue and dead-letter queue names or ids through the plane, validating
batch/retry/concurrency bounds before submission, and treating the deployed
config as authoritative for the consumer set. `[version_metadata]` /
`[bindings].versionMetadata` is also translated into the plane version record;
the runtime object is synthesized by the control plane. `of deploy --tag`
carries a non-empty user tag (at most 128 UTF-16 code units) on the version;
absent or empty tags are untagged and omitted from the wire for compatibility
with older planes. `[observability]` is
version-scoped and passed through with its normalized sampling gates. `[quotas]`
(and wrangler `[limits]`) is default-filled, bounds-checked, and carried on the
version record. `tailConsumers` and `streamingTailConsumers` resolve same-team
target worker names through the plane, reject missing/duplicate/self targets,
and forbid one worker from occupying both channels. Service bindings resolve
same-team target worker names through the plane, support named entrypoints, and
serialize `props` as bounded canonical JSON text. Runtime-only capability
bindings are also translated: `workerLoaders` uses the plane `loader` sentinel,
`unsafeEvals` uses `unsafe-eval`, and `images` / `browser` use their canonical
facade sentinels. `analyticsEngine` bindings carry the logical dataset as the
plane resource id after `[A-Za-z0-9_]{1,256}` validation; no dataset resource is
provisioned or mutated by deploy. Binding names are validated and deduplicated
across all families before submission. Directory-backed `[assets]` /
wrangler `assets` deploys upload verified content-addressed objects and the
manifest before version submission, then carry the `ASSETS` binding and
supported assets-first / run-worker-first routing on the version. The plane
limits are stricter than standalone packing (8192 files, 8 MiB per object,
1 MiB manifest, 512 MiB team quota). Canonical `assets.basePath` mounts are
carried as version-scoped `assetsBasePath`. Precomputed `[bindings].assets`
digests are read-only references to same-team uploaded manifests; they cannot
be combined with assets-first routing because that routing is version-scoped;
see [static assets](bindings/static-assets.md#control-plane-deploy).

Hostnames are reconciled from config rather than carried in the version body.
Native of.toml `hostnames` and wrangler `{ custom_domain = true }` routes are
claimable: deploy attaches missing rows after validating the desired set.
Plain wrangler pattern routes only reference hostnames; unless the same name
is also declared as claimable, they must already be attached and `VERIFIED`
on that worker. For a new worker this means deploying once without the route,
running `of hostnames add --worker <name> <hostname>`, and then restoring the
route config. Platform-owned `MANAGED` hostnames (for example a default
worker domain) are ignored for reconciliation. Every `CUSTOM` row must match
config exactly: rows absent from config fail the deploy before any mutation
because the plane cannot distinguish config-managed rows from manually-added
rows. Remove them explicitly with `of hostnames rm` or declare them in
config; deploy never deletes hostname rows itself. For a worker with no
active version, missing claims are attached before activation so a global
hostname conflict fails before a version is created. For an already-active
worker, claims are attached only after the new version activates so a failed
deploy cannot expose the old version at a new hostname; if that later attach
fails, the version may already be active and the operator must fix the
hostname conflict or retry after a transient error. Deploy output reports the
number of newly attached rows as `hostnamesAttached`. Binding families the
CLI cannot translate are rejected before submission — they are never silently
dropped.

Control-plane runtime e2e is opt-in because it needs an already-running
all-in-one plane/cell/runtime stack. With that stack up, run
`PLANE_ADMIN_TOKEN=... npm run test:cli-runtime`; it builds `of`, performs
login/deploy/hostname/status/versions/logs/delete through the real CLI, and
asserts the worker's actual ingress response. It is intentionally not part of
the default `npm test` path.

Control-plane Durable Object class rows can be inspected with
`of durable-objects list --worker <worker>`. Cross-worker transfer is an
explicit lifecycle operation, never an implicit deploy replay:

```sh
of durable-objects transfer --worker <destination> \
  --from-script <source> --from <sourceClass> --to <destinationClass>
```

The plane resolves `<source>` in the same team/cell, atomically moves the
existing class row, preserves its server-minted `uniqueKey` and storage mode,
and records transfer lineage for the cell. The command fails closed when the
destination class exists, the source class already has transfer lineage, or an
active version still references the source class. Deployments must first remove
those active references; `[[migrations]] transferred_classes` remains rejected
at deploy because lifecycle ordering cannot be inferred safely from config.

Same-worker rename and delete are also explicit lifecycle operations:

```sh
of durable-objects rename --worker <worker> --from <oldClass> --to <newClass>
of durable-objects delete --worker <worker> --class <class> --yes
```

Rename carries the same `uniqueKey` forward. Delete uses the plane's direct
class-delete endpoint, fails with 404 when the class is absent, and fails with
409 while an active version still references the class. Inactive historical
versions do not block deletion, but activating them afterwards fails closed.
Signed deletion tombstones authorize the cell to destroy exactly that storage
key. Both operations remain outside implicit deploy replay.

SQLite-backed objects can be exported from committed cold storage without
freezing or starting their writer:

```sh
of durable-objects export --worker <worker> --class Counter --name <objectName> --output object.sqlite
of durable-objects export --worker <worker> --class Counter --id <64-hex-object-id> --output object.sqlite
of durable-objects export --worker <worker> --class Counter --name <objectName> --dry-run
```

Exactly one of `--name` and `--id` is required. The plane resolves the class's
server-minted storage key, queues a read-only cell operation, and returns a
digest-checked artifact; the CLI verifies the digest, folds an optional SQLite
journal sidecar into the reconstructed image, validates SQLite integrity, and
only then renames the result into `--output`. Without `--output`, the command
writes `<name-or-id>.sqlite` in the current directory and refuses to replace
an existing file; an explicit `--output` path may be replaced atomically.
`--dry-run` performs no export and prints the resolved cell, namespace key and
object stem. An incomplete export still exits 0: scripts must inspect the
`incomplete` field in `--json` output rather than inferring freshness from the
status code. The command also prints a human-readable warning in that case.
Export artifacts are capped at 1 GiB end to end (the same transfer-artifact
ceiling as database exports); a larger object fails the operation instead of
producing a truncated file.

The export reflects what reached the object store: the last committed snapshot
plus the WAL segments already uploaded. With WAL replication disabled only the
snapshot interval applies, so the export can be minutes stale, and even a
complete export does not promise the newest acknowledged writes. The file
includes internal tables (`_cf_*` / `_of_*`) and excludes in-memory state. It
is a read-only artifact: editing it changes nothing in the object, and there
is no import or restore path. Only SQLite-backed classes are supported; a
KV-only class fails the operation.

Control-plane Hyperdrive deploys resolve `database_tenant` as a plane
Hyperdrive resource name or server-minted id in the deploy team/cell. The
resource must have credentials configured; deploy fails before worker/version
creation otherwise. `of hyperdrive list|create|get|credential|delete` manages
those rows. `--origin` must be a credentialless `postgres://host[:port]/db`
URL without a fragment; the only accepted query parameters are `sslmode`
(`require`, `verify-ca` or `verify-full`) and percent-encoded PEM
`sslrootcert`, passwords are read only from stdin, and delete is rejected
while a version references the resource. See
[Hyperdrive](bindings/hyperdrive.md#control-plane-deploy-and-resource-management).

Control-plane PG deploys resolve the wrangler `id` as a plane PG tenant
resource name or server-minted id in the deploy team/cell. The tenant must
have a credential configured; deploy fails before worker/version creation
otherwise. `of pg list|create|get|update|credential|delete` manages those rows.
Tokens are read only from stdin and never printed back, `update` intentionally
changes endpoint/tenant slug/read-only fencing and increments the provider
credential version, delete is rejected
while a version references the tenant, and deletion is catalog-only because
PG endpoints are external/platform infrastructure rather than cell-local
storage. See [PG](bindings/pg.md#control-plane-deploy-and-resource-management).

Control-plane K2 deploys resolve `stream` as a display-name-only reference
to a stream row in the deploy team/cell. The version carries the row's
server-minted 32-hex id; missing streams fail before worker/version creation.
`of k2 list|create|get|delete` manages those rows. Creation is idempotent for
an existing name. Delete submits an asynchronous kind-scoped of-sql drop op,
waits a bounded time for the terminal result, keeps the catalog row until the
DONE ack, rejects new bindings while pending, and mints a fresh id for
re-creation after completion. Delete is rejected while any version references
the stream. See
[K2](bindings/k2.md#control-plane-deploy-and-resource-management).

Control-plane Durable Object deploys translate `durable_objects.bindings` and
the additive subset of `[[migrations]]` (`new_classes` / `new_sqlite_classes`).
Own-worker classes missing plane-side are carried as additive
`durableObjectClasses` declarations on the version; existing rows keep their
server-minted storage identity and a different `enableSql` mode fails before
submission. `script_name` targets must be active same-team workers that already
declare the class. `renamed_classes`, `deleted_classes`, and transfers are not
replayed by deploy because the plane's class rows are worker-scoped mutable
lifecycle state; those configurations fail explicitly rather than being dropped
or partially applied. Removing a migration from config never deletes the class
row. Deploy output reports `durableObjectClassesDeclared`.

Control-plane container creation reads secret values with
`--secret-file <path|->` in dotenv `KEY=VALUE` form. The legacy `--secret`
argv form is rejected before any create request, and parse or validation
errors do not include secret values.

Control-plane container build variables and build secrets are managed with
`of containers build-env list|set|delete`. `list` prints public values and
secret entries as names only. `set` writes the whole variable set with the
plane revision as a compare-and-swap precondition; unchanged secrets are sent
back without values so the plane preserves them. A 412 conflict fails the
command instead of overwriting another writer; list the environment again and
retry. `delete` uses the plane's single-variable delete route under the same
precondition. Secret values are read only from the hidden prompt or piped
stdin with `KEY --secret`, never from argv, and are redacted from command
output. Plane step-up challenges are reported as actionable CLI errors:
step-up is specific to console sessions, so use a scoped API key for CLI
access or confirm the action in the console.

Control-plane Secrets Store deploys bind existing team-level plane rows by
`storeId`/`secretName`; values never enter the version body or CLI output.
`of secrets-store list|put|delete|publish` manages those rows, with secret
values read only from stdin and successful mutations published explicitly.
See [Secrets Store](bindings/secrets-store.md#control-plane-deploy-and-secret-management).

Control-plane Vectorize deploys resolve `index_name` to existing
server-minted plane indexes and fail closed on missing or immutable-spec
mismatches. `of vectorize list|create|delete` manages those indexes; delete
waits for the plane's `STORAGE_PURGE` cell operation. Data-plane commands
(`insert`, `upsert`, `query`, `get-by-ids`, `delete-vectors`) and
metadata-index commands are not exposed yet: the control plane has no
Vectorize data-plane API, so they are blocked on plane API design and the CLI
reports that explicitly rather than calling nonexistent routes. See
[Vectorize](bindings/vectorize.md#control-plane-deploy-and-index-management).

Control-plane Workflows declarations are mutable plane rows rather than
entries in the deploy-source version body. Deploy validates and idempotently
upserts the `[[workflows]]` entries present in config after ensuring the
worker and before submitting the version; it never deletes rows absent from
config. Deletion is explicit through `of workflows delete`, and repeated
deploys are the recovery path after a partial upsert failure. `of workflows
list|upsert|delete` manages declarations. `of wfop` submits instance
operations through the plane and waits for the terminal cell-op result; a
timeout means the operation outcome is unknown, not failure or success.
See [Workflows](bindings/workflows.md#control-plane-deploy-and-operations).

Control-plane Flagship deploys translate `[[flagship]]` bindings and upsert
apps explicitly present in `flagship.json` into the plane app store. Bound
apps absent from that file must already exist plane-side; deploy never
synthesizes over hosted apps or deletes unreferenced apps. `of flagship
list|get|put|delete` manages those team-level apps and publishes successful
writes; `of flagship publish` is the explicit recovery path if publication
fails after a store mutation. See
[Flagship](bindings/flagship.md#control-plane-deploy).

Control-plane deploy preserves wrangler typed `[vars]`: strings remain plane
worker vars, while numbers, booleans, nulls, arrays and objects are submitted
as typed JSON values and become version-scoped `jsonVars` plane-side. Each
non-string value is limited to 16 KiB when JSON-encoded. `--var` overrides
remain string values, matching their CLI input shape. Standalone deploys keep
the legacy compatibility behavior of JSON-encoding non-string vars into text
bindings.

Before uploading a control-plane deploy, `of` compares local vars and secret
keys with the worker detail (`vars`, `jsonVars`, `secretKeys`) and prints a
diff of vars that will be removed, changed, or added, plus configured secret
keys missing remotely. Values that look like secrets or are long are redacted,
and secret values are never fetched or printed. On an interactive terminal it
prompts when vars would be removed or changed; `--yes` skips the prompt,
non-interactive deploys print the diff and continue, and `--strict` fails when
vars would be removed. `keep_vars = true` sends `keepVars: true` so the plane
merges per key and keeps remote-only vars. The diff's `varsRevision` is sent
as `expectedVarsRevision`; on HTTP 409 an interactive deploy refetches and
re-confirms, while `--yes` and non-interactive runs fail with a clear retry
message. Standalone deploys are unaffected.

Control-plane `versions list` prints the plane's version records as JSON.
`rollback` activates an existing version through the plane and publishes the
cell; it does not create a new version. Control-plane `hostnames` reads the
worker detail response and add/remove operations publish configuration
revisions asynchronously. Manual `hostnames add` creates a `CUSTOM` +
`VERIFIED` row in the reference plane; because deploy treats custom hostnames
as config-controlled state, either mirror manual rows in config or remove
them before the next deploy.

Control-plane secret commands use the selected login profile (`--profile` or
`OF_PROFILE`). `KEY` is the worker binding name (`--name` is accepted as a wrangler-style alias for `--worker`). `put` reads the value from
stdin only; `ls` prints keys only, never values. Secret writes and deletes are
published by the plane as configuration revisions and converge asynchronously
on the cell.

A control-plane `of deploy --secrets-file <file>` accepts dotenv-style
`KEY=VALUE` entries. Entries are normally uploaded as worker secret binding
keys directly. For a `of.toml` `[secrets]` table (binding name → standalone
secretRef), an entry whose key matches a configured secretRef is uploaded
under the corresponding binding name instead. Deploy fails before creating a
new worker if a declared secret binding has neither an uploaded value nor an
existing control-plane secret. Secret uploads use the plane's per-key API, so
a failed multi-secret deploy can leave earlier keys updated; retrying the same
deploy is idempotent.

Two root-level ops are machine-oriented diagnostics and print raw text/JSON:

```text
of metrics       --root <dir>                    (Prometheus text off the mgmt socket)
of queue-metrics --root <dir> (--queue-id <26 chars> | --queue-name <name> [--tenant <id>])
```

Version lifecycle details (`deploy --preview`, `promote`, `versions
list`, preview URLs, and the current MVP limits) are in
[deploy versions](versioning.md). A preview deploy's JSON output (and
`/v1/deploy`, `/v1/versions`) carries a signed, expiring `previewUrl` —
`null` unless the host configures both `[preview] domain` and
`tokenSecretFile` in `root/config/of-host.toml` (previews are
token-gated by default; `of versions share` mints a fresh link).

`--config-sandbox=worker` evaluates `cloudflare.config.*` and
`wrangler.config.ts` / `.js` in a workerd dynamic worker instead of the
default Node loader; it needs `OF_WORKERD_BIN` and fails closed without
one. In Node mode `of` prints a stderr warning before evaluating an
executable config because project code can access files and the network
with the invoking user's privileges; never run `of check` on untrusted pull
requests in Node mode. Independently of the config sandbox, a static
`[build] command` also runs through `sh -c` where the custom-build hook
applies, before `of check`, `of build`, `of deploy` and `of dev`, so
those commands must not run on untrusted checkouts either. Static wrangler
files and `of.toml` are otherwise read as before. See
[config-sandbox-spike.md](config-sandbox-spike.md).
