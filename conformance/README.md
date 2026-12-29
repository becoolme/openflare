# Binding-layer conformance

## Current coverage

Executable cases cover KV, R2, D1, Queues, Cache, Cron, Durable Objects,
static Assets, plain Vars, the basic Rate Limiting binding result, the
K2 produce binding, and
Browser (`puppeteer.launch`/`connect` over the `/v1/*` control surface
against the vendored kitesurf engine, including a PNG screenshot
golden).
D1 coverage includes prepared-statement calls, Sessions, `dump()`,
`raw({columnNames})`, and the documented 50 MB query-result limit.
The areas that need infrastructure or protocols the runner cannot yet
exercise are listed in [`UNVERIFIED.md`](UNVERIFIED.md), including service
bindings, Hyperdrive, Secrets, WebSockets, and Workflows. A listed case
does not claim the entire binding API is covered.

OpenFlare runs unmodified workerd, so the workerd runtime itself does
not need re-testing. What this suite proves is the **binding layer**:
facade (vendored `KVNamespace` / `R2Transport` / d1-api / queue-broker
shims), `of-provider`, `of-sql`, DO storage, the queue dispatcher,
and the cron runner behave the way Cloudflare documents.

Cases are **golden-behavior fixtures**: every `expect` must cite where
the expected value comes from (Cloudflare docs URL or a repo test
file) in the case's `evidence` list. Behavior with no citation goes in
[`UNVERIFIED.md`](UNVERIFIED.md), never into an expectation.

## Layout

```
conformance/
  run.mjs                 the runner (pure Node, importable lib + CLI)
  deploy-standalone.sh    deploy hook for the docker compose stack
  restart-standalone.sh   restart hook for the docker compose stack
  cases/<binding>/<id>/   one deployable worker project per case
    case.json             declarative steps + expected responses + evidence
    worker.js             the probe worker
    wrangler.jsonc|of.toml  deploy manifest (bindings + hostnames/routes)
  security/               published runtime vulnerability reproductions
    run.mjs               one resource-limited workerd process per case
    sandbox.json          egress/quota policy shared with the parity test
    cases/<id>/           case.json + worker.js (+ optional script/wasm)
  real-projects.json      pinned OSS Workers projects for manual regression
  results/                generated reports (latest.json + latest.md)
  test/                   node:test unit tests (no workerd needed)
```

`conformance/` is deliberately **not** a workspace member — nothing
here affects `cargo test --workspace`.

## Runtime security regression

`conformance/security/` replays published workerd/V8/Brotli vulnerability
reproductions against the pinned binary, in the same egress/quota sandbox
shape `of-config` renders for a tenant. Each case runs in its own
resource-limited process; a crash, hang or unexpected result fails it.
The `real-workerd` CI job runs the corpus, and a nightly workflow keeps a
dated report. See
[`docs/security-regression.md`](../docs/security-regression.md) for the
case format, the sandbox parity test and the process for adding a case.

## Running

Against the standalone compose stack (real workerd):

```sh
cp /path/to/workerd deploy/standalone/workerd   # pinned, digest-checked
WORKERD_SOURCE=file WORKERD_SHA256=<from deploy/docker/workerd.lock> \
  deploy/standalone/up.sh

node conformance/run.mjs \
  --url http://127.0.0.1:8080 \
  --deploy-cmd ./conformance/deploy-standalone.sh
```

The runner stages each case directory (manifest + worker modules,
minus `case.json`/docs), calls the deploy command once per case with
`CASE_DIR`/`CASE_ID`/`CASE_HOSTNAME` in the environment, waits for the
first step to pass within the case's readiness budget, then runs the
steps and writes `results/latest.json` + `results/latest.md`.

Options (`node conformance/run.mjs --help`):

| flag | meaning |
| --- | --- |
| `--url <base>` | ingress base URL (required) |
| `--deploy-cmd <shell>` | deploy hook; `$CASE_DIR` is the staged dir |
| `--no-deploy` | skip deploys; cases assumed already live |
| `--restart-cmd <shell>` | restart hook; `$RESTART_SERVICES` is the ordered service list (default `conformance/restart-standalone.sh`) |
| `--no-restart` | never restart; cases with a restart step report `skipped` (fatal under `--fail-on-skip`) |
| `--restart-timeout <ms>` | restart hook budget (default 120 s) |
| `--host <name>` | override the Host header for every request |
| `--stub` | the stack runs the stub runtime; `requiresWorkerd` cases report `skipped` (validates the runner itself without workerd) |
| `--only <regex>` | run a subset of case ids |
| `--ready-timeout <ms>` | per-case readiness budget (default 90 s) |
| `--timeout <ms>` | per-request timeout (default 15 s) |
| `--fail-fast` | stop a case at its first failed step |
| `--fail-on-skip` | exit 1 when any case is skipped (release gate: a skipped case did not prove its binding) |
| `--record` | store each step's observed `{status, body}` in the report for `diff.mjs` |
| `--target <name>` | report stack label; `cloudflare` also skips cases with `cloudflare: false` in case.json |
| `--list` | print `real-projects.json` entries and exit |
| `--validate` | validate all manifests and exit |

A deploy hook may print `OF_CASE_HOSTNAME=<host>` on stdout to set the
per-case request Host (hostname-routed targets like workers.dev, where
the manifest's `*.of.local` route does not exist). An explicit `--host`
still wins.

### Control-plane-backed all-in-one stack

`conformance/deploy-plane.sh` deploys the reusable pilot manifest subset (KV, R2,
D1, queues, and vars) through the all-in-one control plane instead of the standalone
single-container management API. It creates scratch team-scoped resources per case,
uses `deploy-source`, waits for the publication to be applied, and prints the managed
worker hostname. Unsupported manifest keys fail closed rather than reducing the probe.

```sh
PLANE_URL=http://127.0.0.1:8787 OF_CELL_ID=local \
node conformance/run.mjs \
  --url http://127.0.0.1:8080 \
  --deploy-cmd ./conformance/deploy-plane.sh \
  --only '^(queues-binding-delay|kv-basic|r2-basic|d1-basic|vars-basic)$' \
  --fail-on-skip --record --target openflare-plane
```

`PLANE_ADMIN_TOKEN` must be present in the environment. This hook is probe infrastructure
only; it does not change the pinned runtime revision or claim coverage for manifest features
outside the listed pilot families.

Exit code: `0` when nothing failed (skips are fine unless
`--fail-on-skip` is passed), `1` on any failed step (or on a skip with
`--fail-on-skip`), `2` on usage/manifest errors.

## Inbound TCP (`connect` handler)

`conformance/tcp/` checks the `connect(socket, env, ctx)` handler. On
Cloudflare that handler is reached through Spectrum, which the HTTP runner
cannot drive, so the reference is `wrangler dev` with wrangler's local
`connect` entries. `of dev` serves the same entries (see
[Worker TCP ingress](../docs/worker-tcp-ingress.md#local-development-of-dev)).

Each case under `conformance/tcp/cases/<id>/` is a `case.json`, a
`worker.js` and a `wrangler.toml` whose `{{PORT}}` the runner fills with a
free port. A step writes each `exchange[].send`, reads each `reply` before
any close, half-closes, and expects exactly `final` before the server's
EOF. Cases: `tcp-echo`, `tcp-half-close`, `tcp-do-handoff`
(`stub.connect()` to a Durable Object's `connect` handler) and
`tcp-service-handoff` (`env.SVC.connect()` to a `WorkerEntrypoint`).

```sh
# OpenFlare (the real-workerd CI job runs this)
node conformance/tcp/run.mjs --of target/debug/of --workerd <workerd>

# Reference: the pinned wrangler from conformance/cf-tooling
npm ci --prefix conformance/cf-tooling --ignore-scripts --no-audit --no-fund
node conformance/tcp/run.mjs \
  --wrangler conformance/cf-tooling/node_modules/.bin/wrangler \
  --of target/debug/of --workerd <workerd>
```

Every target named must produce the expected bytes. Run the reference when
you add or change a case; CI runs only the `of` target.

## Release gate

`.github/workflows/conformance.yml` runs this suite weekly and on
`workflow_dispatch`: it builds the standalone compose stack with the
workerd binary pinned in `deploy/docker/workerd.lock`, deploys every
case, and runs with `--fail-on-skip`. A release must cite a green run of
that workflow (the run carries the `conformance-report` artifact); the
per-PR `ci` job only runs the runner's unit tests, which never touch a
stack.

`.github/workflows/release.yml` enforces this before its build matrix
starts with `scripts/check-conformance-gate.mjs` (repository metadata
plus one workflow-runs API read, no extra CI on routine development):

- A green run for the exact release commit qualifies (it proves the
  commit being released).
- Otherwise a green run on the default branch completed within the last
  14 days qualifies, so a release cut shortly after a weekly run is not
  blocked just because the run predates the release commit.
- With neither, the release fails before building and prints how to
  dispatch `conformance.yml` for the release commit and wait for green.
- A `workflow_dispatch` release may pass `conformance_override_reason`
  to bypass the gate deliberately. A tag push has no override input.
  The non-empty reason is recorded in `dist/manifest.json` and in the
  release notes. A passed gate records the cited run URL, commit, branch
  and completion time in `dist/manifest.json` and cites the run URL,
  commit and completion time in the release notes instead of publishing
  silently.

### When the stack will not come up

`docker compose up --wait` reports only `container … is unhealthy`; it
does not say why. Two layers now surface the cause:

- `deploy/standalone/up.sh` wraps the bring-up and dumps
  `docker compose ps -a` plus each unhealthy/non-zero service's last
  200 log lines (use it in place of the bare compose command).
- `conformance/deploy-standalone.sh` runs the same check before every
  case deploy, so a stack that degraded mid-run fails with logs instead
  of a readiness timeout.

The weekly workflow file is maintained separately; switching its
bring-up step to `deploy/standalone/up.sh` gives the job log the same
diagnostics. `of-sql` exiting with `OF_SQL_DURABILITY_SAME_DEVICE`
means the dev-only exemption documented in
[`deploy/standalone/README.md`](../deploy/standalone/README.md#durability-in-this-stack-devci-only)
is missing from the generated `of-sql.toml`.

## Differential vs Cloudflare

The same cases can run against real Cloudflare; `diff.mjs` then
compares the two stacks' *observed* responses field-by-field — a
divergence is a real behavioral difference (a compat gap, or a wrong
expectation in the case fixture), not a pass/fail against golden
behavior.

```sh
# side a: the standalone openflare stack (as above, plus --record)
node conformance/run.mjs --url http://127.0.0.1:8080 \
  --deploy-cmd ./conformance/deploy-standalone.sh \
  --record --results conformance/results/openflare

# side b: real Cloudflare (wrangler + CF_API_TOKEN/CF_ACCOUNT_ID)
node conformance/run.mjs --url https://workers.dev \
  --target cloudflare \
  --deploy-cmd ./conformance/deploy-cloudflare.sh \
  --no-restart --record \
  --results conformance/results/cloudflare

node conformance/diff.mjs \
  --a conformance/results/openflare/latest.json \
  --b conformance/results/cloudflare/latest.json \
  --out conformance/results/diff
node conformance/cf-teardown.mjs   # delete what the CF pass created
```

How the Cloudflare pass works:

- `cf-deploy.mjs` provisions the bindings each case's `wrangler.jsonc`
  names (KV namespaces → real ids, D1 → real `database_id`, R2 buckets,
  queues — all `conf-*` named, idempotent on reruns), drops the
  `*.of.local` routes for `workers_dev`, `wrangler deploy`s, and
  reports `<worker>.<subdomain>.workers.dev` back via
  `OF_CASE_HOSTNAME`. `--url https://workers.dev` reaches the CF edge;
  the per-case Host header selects the worker.
- Everything created is appended to `conformance/results/cf-state.json`;
  `cf-teardown.mjs` deletes exactly that ledger (run leftovers stay
  recorded for a retry).
- `CLOUDFLARE_API_TOKEN` + `CLOUDFLARE_ACCOUNT_ID` are required;
  `WRANGLER` overrides the binary, `CF_STATE`/`CF_SUBDOMAIN` the paths
  and subdomain fallback. Install the lock-pinned CLI with
  `npm ci --prefix conformance/cf-tooling --ignore-scripts --no-audit --no-fund`
  and point `WRANGLER` at `conformance/cf-tooling/node_modules/.bin/wrangler`;
  install scripts stay disabled so they cannot read the account credentials.
- Cases report `skipped` (never silently "pass") when they cannot run:
  `case.cloudflare=false` under `--target cloudflare` (e.g.
  `cache-basic` — `caches.default` needs a custom zone, and the case
  only has a `of.toml` manifest), and every restart-step case under
  `--no-restart` since real Cloudflare cannot be restarted by the suite.

`.github/workflows/conformance-diff.yml` wires both passes +
`diff.mjs` + teardown into one weekly scheduled job, with manual dispatch
for on-demand evidence. The job binds the `cloudflare-conformance` GitHub
environment. A repository maintainer must create that environment, restrict
deployments to `main`, and add `CF_API_TOKEN` and
`CF_ACCOUNT_ID` there before the scheduled comparison can use the real
account. Do not require manual environment approval for this job: the weekly
run is unattended and would wait instead of producing evidence. Do not add
same-named repository or organization secrets for this workflow: they are
also visible to the job and would bypass the approved environment boundary
without being distinguishable in the run. Do not paste credential values
into issues, pull requests or workflow logs.

If either secret is absent, the workflow still fails, but first publishes
`configuration-unavailable.json` and `configuration-unavailable.md` with
status `configuration-unavailable`; that artifact means no comparison ran
and is neither a parity pass nor a parity failure. It deliberately does not
use the `diff.json`/`diff.md` names, so it cannot be mistaken for a completed
zero-divergence comparison. A completed comparison instead carries status
`comparison-completed` and `comparisonCompleted: true` in `diff.json`,
whether or not individual cases diverged. Once configuration is available,
`diff.mjs` exits 1 on any `diverged`/`missing` case unless `--no-fail`;
`not-recorded` verdicts mean one side ran without `--record`.

## Running against workerd's bundled modules

`conformance/reference.mjs` runs a case against workerd's **bundled
modules** (`/workerd/kv.js`, `d1.js`, `r2.js`, `ratelimit.js`) instead of
the facades, one `workerd serve` process per case. It is the drift
detector for the bindings we reimplement; see
[`docs/workerd-bundled-modules.md`](../docs/workerd-bundled-modules.md).

```sh
# run kv/d1/r2/ratelimit cases on the bundled stack
node conformance/reference.mjs \
  --workerd /path/to/pinned/workerd \
  --capnp   /path/to/pinned/workerd.capnp

# diff against an OpenFlare run
node conformance/reference.mjs \
  --workerd /path/to/pinned/workerd --capnp /path/to/workerd.capnp \
  --against conformance/results/latest.json
```

- The config is rendered the way workerd's own `cli/wrangler.rs` wires
  bundled modules (per-case DO `uniqueKey`, sqlite-backed classes, disk
  services), so it is the real bundled wiring.
- Supported manifests: `kv_namespaces`, `d1_databases`, `r2_buckets`,
  `ratelimits`, `vars`. Anything else (queues, cron, DO classes,
  workflows, assets, `of.toml`) reports `skipped` with the unmapped
  keys — never a silently reduced stack.
- workerd gates bundled modules behind `--experimental`; the runner
  passes it (the fork keeps the gate, and of-host does the same).
- The run is a detector, not a gate: steps where the bundled module
  diverges from the case expectation (client-side validation shapes,
  `dump()`, response-size limits) are findings to triage, so CI runs it
  `continue-on-error`.

## Adding a case

1. `conformance/cases/<binding>/<id>/` — `<id>` is lower-kebab and must
   equal `case.json`'s `id`; the `<binding>` dir name must equal the
   case's `binding` field.
2. Write `worker.js` (the probe) and a manifest (`wrangler.jsonc` or
   `of.toml`) with a unique `name` and a `*.of.local` route/hostname.
   The manifest's first route/hostname is used for the `Host` header
   unless `case.json` sets `hostname` or `--host` is given.
3. Write `case.json`: `schemaVersion: 1`, `id`, `binding`, `title`,
   `requiresWorkerd`, `evidence` (doc URLs / repo test paths — at
   least one, required), and `steps`: `[{name, request, expect,
   retry?}]`.
   - `request`: `method` (default GET), `path`, `headers`, and one of
     `body` / `json` / `bodyBase64`.
   - `expect`: `status` (int or list), `headers` (exact,
     `{contains}`, `{matches}`, `{absent:true}`), `body`,
     `bodyContains`, `bodyMatches` (regex), `json` (recursive subset:
     objects recurse key-wise and ignore extra keys, arrays must have
     the same length and subset-match element-by-element),
     `jsonEquals` (exact, order-insensitive for objects).
   - `retry: {timeoutMs, intervalMs}` re-runs the request until the
     expect passes — use it for eventually-consistent effects (queue
     delivery, cron ticks, alarms). Step 0 always retries up to the
     case's readiness budget after a deploy.
   - **Deploy convergence drift**: after a deploy the draining old
     workerd process and the new one serve concurrently for a window
     (tens of seconds on the standalone stack). Step 0 passing only
     proves the new code exists *somewhere* — a later step can still
     land on the old process. Therefore any step that asserts behavior
     only the new `worker.js` has (a new route, a changed response
     shape) must carry `retry` with a budget that covers the drain
     (60s works), or it will flake deterministically in CI. The
     canonical example is `browser/basic`.
   - **Keep probes self-contained per request**: assertions that
     accumulate state across requests in module-level state (counters,
     Sets of observed ids) are cross-isolate fragile — the same drift
     window means one request mutates the old process's copy and the
     next reads the new one's. Either derive the assertion inside a
     single request (open–close–inspect your own session, see
     `/history` in `browser/basic`) or reset state at the probe's
     start.
   - A step may instead be a restart action — see
     [Restart steps](#restart-steps).
4. Prefer **normalized responses**: the worker maps volatile values
   (etags, epochs, durations) onto stable booleans/shapes so the JSON
   expectation stays deterministic.
5. `node conformance/run.mjs --validate` must pass; `npm test` checks
   every manifest.

## Restart steps

A step is either an HTTP assertion (`request` + `expect`) or a restart
action. A restart step restarts the runtime processes that host workerd
**in place** — the compose hook uses `docker compose restart`, so no
volume is recreated and nothing is redeployed — and then polls a
readiness probe until it matches:

```json
{
  "name": "restart the runtime process",
  "restart": {
    "services": ["of-host", "of"],
    "waitReady": {
      "request": { "path": "/state" },
      "expect": { "status": 200 },
      "timeoutMs": 90000,
      "intervalMs": 500
    }
  }
}
```

- `services` is an ordered list handed to the hook verbatim. On the
  standalone stack the order matters: `of-host` supervises workerd and
  `of` joins its network namespace, so `of` is restarted after
  `of-host`.
- `waitReady` is **required**. The runner probes it after the hook
  returns, with no fixed sleeps; a probe that never matches within
  `timeoutMs` fails the step.
- The hook (`--restart-cmd`) receives `RESTART_SERVICES` and `CASE_ID`
  and must exit non-zero when the restart did not happen. Any hook
  failure fails the case: a restart case can never pass without the
  restart.
- With `--no-restart` (or no hook at all) a case that declares a restart
  step is reported `skipped`; `--fail-on-skip` makes that fatal for a
  release gate.
- The default hook is `conformance/restart-standalone.sh` (logged at
  start-up); stacks without that compose topology pass their own
  `--restart-cmd` or `--no-restart`.

`do-alarm-restart` uses this to prove that an armed DO alarm fires in
the new process and that pre-restart storage is still present.

## Reading the report

`results/latest.json` — one record per case:
`{id, binding, status: passed|failed|skipped, reason?, steps:[{name,status,failures?,actual?}]}`.
`results/latest.md` — the same as a Markdown table plus a failure
detail section. `skipped` means the case could not run here (stub
stack), not that it passed.

## Changelog

- 2026-12-29: Added `conformance/tcp/`: inbound TCP cases (echo,
  half-close, Durable Object and service-binding hand-off) run under
  `of dev` in CI and checked against `wrangler dev`; see
  [Inbound TCP](#inbound-tcp-connect-handler).
- 2026-12-16: `release.yml` now gates every release on a green Binding
  conformance run (exact release commit or default-branch run completed
  within 14 days), with a recorded dispatch override reason; see
  [Release gate](#release-gate).
- 2026-12-08: Added `conformance/security/`: a resource-limited suite that
  replays published workerd/V8/Brotli vulnerability reproductions against
  the pinned runtime, with a parity test against the production sandbox
  render and a nightly CI report (see
  [`docs/security-regression.md`](../docs/security-regression.md)).
- 2026-11-21: Standalone bring-up now opts into the dev-only
  `allowSameDeviceDurability` exemption (Docker named volumes share one
  device), so the weekly gate can actually boot `of-sql`; added
  `deploy/standalone/up.sh` and a health preflight in
  `deploy-standalone.sh` that dump the failing service's logs instead of
  only `container … is unhealthy`.
- 2026-11-20: Added restart steps (`restart: {services, waitReady}`)
  and the `restart-standalone.sh` hook, so a case can restart the runtime
  in place and gate the next step on a readiness probe. `do-alarm-restart`
  proves DO alarm persistence across a process restart; the alarm-restart
  clause is gone from `UNVERIFIED.md`.
- 2026-11-20: Added the `d1-dump-raw` fixture: `dump()` SQL export
  (empty database, exact quoting/escaping, restore round-trip),
  `raw({columnNames:true|false})`, duplicate/empty result shapes, and the
  documented 50 MB query-result error. Removed the D1 `dump()` entry from
  `UNVERIFIED.md`.
- 2026-11-20: Added basic Assets, Vars, and Rate Limiting fixtures; listed
  unsupported multi-worker, database, secret, WebSocket, workflow, and
  advanced asset behaviors as unverified.

## real-projects.json

Pinned public Workers projects (Cloudflare templates and community
apps) used as a real-world regression set. `expect` records the known
state (`works|partial|fails|unknown`); update it, and `notes`, when a
run changes the picture. `node conformance/run.mjs --list` prints the
manifest.

### `of dev` smoke run

`real-projects-dev.mjs` clones every project at its pinned commit,
installs it, runs its build, starts `of dev` on it and probes its
routes:

```sh
cargo build --release -p of-local --bin of
node conformance/real-projects-dev.mjs                 # all projects
node conformance/real-projects-dev.mjs --only serverless-dns,ccbikai-sink
```

Checkouts, installs and per-project logs (`setup.log`, `dev.log`) are
cached under `~/.cache/openflare/real-projects` (`--cache`,
`$OF_REAL_CACHE`); `--skip-install` reuses them. `--of-arg` passes
extra flags to `of dev` (for example `--allow-unpinned-workerd`).
Needs node, git and whatever package manager a project's lockfile
names (npm, pnpm, yarn, bun).

Each project ends as PASS, FAIL, XFAIL (failed, `expect: "fails"`)
or XPASS (passed despite `expect: "fails"`). The exit code is 1 when
any project FAILs, so a project that is not supposed to work yet must
say `expect: "fails"` with the reason in `notes`.

The optional `dev` block on an entry tunes the run:

| field | default | meaning |
|---|---|---|
| `install` | from the lockfile (`npm ci`, `pnpm install --frozen-lockfile`, …) | install command run in the project dir; `false` skips it |
| `build` | none | command run after install, for example `npm run build` or a wrangler `build.command`, which `of` does not run itself |
| `dir` | `.` | directory, relative to `path`, that `of dev` runs in |
| `checks` | `[{"path": "/", "status": "<500"}]` | requests made once the worker serves; `status` is a number, `"2xx"`, `"<500"` or an array of those, `bodyIncludes` an optional substring |
| `env` | none | extra environment for install, build and `of dev` |
| `ofArgs` | `[]` | extra `of dev` arguments, e.g. `["--env", "prod"]` for configs with named environments |
| `readyTimeoutS` | 180 | how long to wait for `of dev` to start serving |

Bundled-reference disagreements and their evidence are recorded in
[reference triage](../docs/workerd-reference-triage.md).
