# Wrangler configuration support

How `of` reads a Cloudflare wrangler file and what it does with every
key. The parser is `normalize_wrangler_config` in
[`of-local/src/project_cfg.rs`](../of-local/src/project_cfg.rs); every
rejection is a typed `ProjectConfigError` — `OF_CONFIG_UNSUPPORTED_FIELD`
for a key the runtime does not implement, `OF_CONFIG_INVALID` for a
supported key with a bad value. Secret-looking values are redacted from
error messages.

## File selection

`of deploy`, `of check`, `of build` and `of dev` select the first existing
configuration in this order:

1. `cloudflare.config.ts`
2. `cloudflare.config.js`
3. `wrangler.config.ts`
4. `wrangler.config.js`
5. `wrangler.json`
6. `wrangler.jsonc`
7. `wrangler.toml`

The legacy native `of.toml` is a fallback: it is read only when none of
those files exist. Static files are parsed; `cloudflare.config.*` and
`wrangler.config.*` are executable formats evaluated by their respective
loaders. Each file is capped at 256 KiB (`MAX_CONFIG_BYTES`).

`env.<name>` blocks are resolved before normalization:
`NON_INHERITABLE_ENV_KEYS` (`project_cfg.rs:59`) replace the top-level
value wholesale; `name`, `keep_vars` and `send_metrics` may only appear
at top level (`TOP_LEVEL_ONLY_ENV_KEYS`, `project_cfg.rs:82`).

Select a named environment with `--env` when deploying or running locally:

```sh
of deploy --root .of --env staging ./worker
of dev --env staging ./worker
of doctor --env staging
```

The same option applies to remote `of deploy --url` and `of deploy --dry-run`.
If named environments exist and `--env` is omitted, the command fails with
the available environment names instead of using the base config. `--env`
with `of.toml` is rejected because that format has no environment blocks.

## Programmatic `cloudflare.config.ts` / `.js`

`of` evaluates the `cf` CLI's programmatic config through Cloudflare's
own loader instead of shipping an evaluator:

1. The embedded copy of `scripts/load-cloudflare-config.mjs` resolves and
   imports `@cloudflare/config` from the config file's directory upward,
   calls `registerConfigHooks()` and `loadAndParseConfig(path, { mode,
   isPreview })`, converts the parsed config with `convertToWranglerConfig`,
   and prints `{raw, dependencies}` as JSON.
2. `project_cfg.rs` reads that raw wrangler document and feeds it through
   the **same** `resolve_env` → `normalize_wrangler_config` path a
   `wrangler.toml` takes. There is no second mapping table: every key,
   bound and error code below applies unchanged.

`cloudflare.config.*` has the highest precedence in the selection order
above. A lower-precedence file next to it is not read or evaluated.

### Requirements

- **Node.js must be installed** and on `PATH` (override with
  `OF_NODE_BIN`). The helper needs `module.registerHooks`
  (Node >= 22.15) and, for a `.ts` config, Node's built-in TypeScript
  type stripping (Node >= 22.18; this repo pins Node 24).
- **`@cloudflare/config` must be resolvable from the config file**, i.e.
  installed in the project or one of its parent directories, exactly like
  the `cf` CLI expects. The repo root carries it as a devDependency for
  tests and local examples. `of` does not embed `@cloudflare/config`
  itself, so a project missing that dependency fails with
  `OF_CONFIG_LOADER_FAILED`.
- For the default Node evaluation mode, `of` binaries embed the exact
  `scripts/load-cloudflare-config.mjs` they were built from and materialize
  it to a private, content-addressed cache file at run time. A fresh
  single-file install and `of upgrade` therefore need neither a source
  checkout nor a separately installed companion script, and an upgrade
  cannot reuse an older loader by accident. `OF_CF_CONFIG_LOADER` remains
  as an explicit development override.

### `--env` is the eval `mode`

This format has no `[env.*]` blocks; the environment selector is the
`mode` the config factory receives. `--env staging` is passed to the
loader as `--mode staging`, so `defineConfig(({ mode }) => …)` can branch
per environment, and env resolution runs in pass-through mode. `[dev]`
settings do not exist in this format; `of dev` simply has no
dev-table overrides for it.

### `isPreview`

`defineConfig(({ isPreview }) => …)` is supported. `of` passes the
loader's `--preview` flag **only** for `of deploy --preview`:

| command | `isPreview` |
| --- | --- |
| `of deploy <dir>` | `false` |
| `of deploy --dry-run <dir>` | `false` |
| `of deploy --url … <dir>` | `false` |
| `of deploy --preview <dir>` | `true` |
| `of deploy --url … --preview <dir>` | `true` (evaluated client-side) |
| `of dev` / `of doctor` | `false` |

The flag is derived from the deploy **mode**, never from a caller
override, so a production deploy can only ever evaluate the production
branch. The branch is baked into the stored version at pack time:
`promote` later serves exactly what the preview stored, and a preview
can never write the active pointer. `of.toml` and the wrangler family
have no preview branch, so they ignore the flag.

The helper maps `--preview` onto Cloudflare's own
`loadAndParseConfig(path, { isPreview })`; `of` never evaluates the
config itself. See [versioning.md](./versioning.md) for preview URLs,
the `previewUrl` field and the security boundary (a preview never
receives tenant secrets).

### Entrypoints

A `cf-worker` import attribute gives `convertToWranglerConfig` an absolute
`main` path; `of` rebases it onto the worker directory and refuses an
entrypoint that resolves outside it (including through a symlink). The
referenced module is never loaded or executed by the loader — the test
fixture at [`of-local/tests/fixtures/cf-config`](../of-local/tests/fixtures/cf-config)
throws at its top level on purpose.

Only the helper's final JSON object line on stdout is read, so a config
that calls `console.log()` while it is evaluated neither corrupts the
result nor has its output interpreted.

`of` ships the project unbundled (it has no esbuild-style bundler), so a
`.ts`/`.tsx` **worker entrypoint** still fails at pack time with a module
type error even though the config itself may be TypeScript. Pre-build the
worker to `.js`/`.mjs`, or point `worker.entrypoint` at a JS file.

### Restricted child process (default) — not a sandbox

The loader runs as a child of `of deploy` / `of dev` / `of doctor`
with:

- a fixed working directory (the worker project) and no shell involved;
- a **cleared environment**: only a small allowlist is forwarded
  (`PATH`, `HOME`, `TMPDIR`, `LANG`, `TZ`, ...), so `NODE_OPTIONS`,
  `NODE_PATH`, `NODE_EXTRA_CA_CERTS`, cloud credentials and `OF_*`
  never reach the config;
- a wall-clock deadline of 60 s (`OF_CF_CONFIG_LOADER_TIMEOUT_MS`,
  bounded to 100..600000 ms); on timeout the child's whole process group
  is killed, so a config that spawned helpers does not leave them behind;
- bounded stdout (4 MiB) and stderr (64 KiB) — an oversized helper is
  killed instead of buffered without limit, and a leaked inherited pipe
  cannot block the command.

This is **not** a sandbox. A config file is arbitrary Node code: it can
read the filesystem, open sockets, spawn processes and inherit the
invoking user's privileges. Only run `cloudflare.config.*` or
`wrangler.config.*` from projects you trust, exactly as you would for
`wrangler`/`cf`. Before every Node evaluation `of` prints a warning on
stderr naming the config file and stating that project code can access
files and the network with the invoking user's privileges. **Never run
`of check` (or `of deploy`, `of build`, `of dev`, `of doctor`) on an
untrusted project or pull request in Node mode**. `--config-sandbox=worker`
confines executable config evaluation, but it does not sandbox a static
`[build] command` where that hook applies; inspect or remove such a hook
before running these commands on an untrusted checkout, and treat `of check`
as an offline gate only for trusted trees.

### Worker sandbox (`--config-sandbox=worker`)

Pass `--config-sandbox=worker` to evaluate the same config in a workerd
dynamic worker instead: the bundled config gets no host filesystem, no
outbound network and no inherited env beyond an explicit allowlist, and
validation/`convertToWranglerConfig` run in a second dynamic worker with
the same restrictions. The resulting `RawConfig` and the wrangler normalization below are identical.

```sh
OF_WORKERD_BIN=/path/to/workerd \
  of deploy --root .of --config-sandbox=worker ./worker
of check --config-sandbox=worker ./worker
```

`node` stays the default. The sandbox needs a workerd binary
(`OF_WORKERD_BIN`) and fails closed without one. It evaluates both
`cloudflare.config.*` and `wrangler.config.ts` / `wrangler.config.js`.
Static wrangler files are parsed as before because they are not
executable configuration.

`of` binaries embed, at build time, the exact worker-sandbox driver and
its two shim modules. They are materialized together as a
content-addressed private cache tree, so a single-file install or upgrade
needs neither a source checkout nor separately installed companion
scripts, and one component cannot be paired with another version by
accident. `OF_CF_CONFIG_SANDBOX_LOADER` remains as an explicit
development override. `@cloudflare/config` is still a project dependency
for `cloudflare.config.*`: evaluation, validation and conversion all
resolve it from the worker project, never from the embedded driver's
cache location. The host-side driver only resolves and bundles that
package; its code runs inside workerd, like the config. The resulting
config is still whatever the project and its packages produce, so review
it before deploying an untrusted checkout.

One evaluation has a 5 s wall-clock deadline
(`OF_CF_CONFIG_SANDBOX_TIMEOUT_MS`, 100..30000 ms); on timeout the whole
workerd process group is killed and the command exits with
`OF_CONFIG_LOADER_TIMEOUT`. The outer helper deadline
(`OF_CF_CONFIG_LOADER_TIMEOUT_MS`, 60 s default) still bounds bundling +
startup. Full design, isolation results, semantic differences and the
test matrix: [config-sandbox-spike.md](config-sandbox-spike.md).

### Failure mapping

| Failure | Error |
| --- | --- |
| zod parse of the config (helper exit 2) | `OF_CONFIG_INVALID`, message carries the first `path: message` |
| thrown import / missing `@cloudflare/config` / unsupported Node (exit 3) | `OF_CONFIG_LOADER_FAILED` |
| helper exceeded the deadline | `OF_CONFIG_LOADER_TIMEOUT` |
| helper printed invalid JSON or no `raw` object | `OF_CONFIG_LOADER_FAILED` |
| `OF_CF_CONFIG_LOADER` target missing or embedded helper cannot be materialized | `OF_CONFIG_LOADER_FAILED` |
| sandbox bundle/startup/evaluation/payload failure | `OF_CONFIG_LOADER_FAILED` (message carries the phase) |
| sandbox evaluation exceeded `OF_CF_CONFIG_SANDBOX_TIMEOUT_MS` | `OF_CONFIG_LOADER_TIMEOUT` |
| sandbox missing workerd (`--config-sandbox=worker`) | `OF_CONFIG_LOADER_FAILED` (install workerd or use `node`) |

Nothing is silently ignored: a broken programmatic config fails the
command. Zod issues are projected to `code`/`path`/`message` (capped at 20)
before they reach stderr, so config values are not echoed back.

## Programmatic `wrangler.config.ts` / `.js`

Wrangler's own programmatic format is supported in both config sandboxes.
In the default `node` mode a copy of `scripts/load-wrangler-config.mjs`
embedded in `of` imports the file with Node's TypeScript type stripping,
accepts a default-exported object or a function returning one, prints the
resulting object as wrangler-shaped JSON, and `project_cfg.rs` runs it
through the same `resolve_env` → `normalize_wrangler_config` path as every
other wrangler file. In `--config-sandbox=worker` mode the same module is
bundled and evaluated in a workerd dynamic worker (with a Workers-safe
`defineConfig` shim for `import { defineConfig } from "wrangler"`), then
validated and normalized by `of` itself. Named `env` blocks therefore
work the same way they do in static wrangler files.

Requirements and packaging:

- **Node.js must be installed** and on `PATH` (override with
  `OF_NODE_BIN`). Node >= 22.6 is required. TypeScript evaluation uses
  Node's type stripping; Node >= 22.18 (or >= 23.6) strips types
  without a compatibility flag. Node 24 is the tested runtime. A missing
  or unsupported runtime fails with `OF_CONFIG_LOADER_FAILED` and an
  install/`OF_NODE_BIN` hint before the project config is executed.
- `of` binaries embed the exact `scripts/load-wrangler-config.mjs` they
  were built from and materialize it to a private, content-addressed cache
  file at run time. A fresh single-file install and `of upgrade` therefore
  need neither a source checkout nor a separately installed companion
  script, and an upgrade cannot reuse an older loader by accident.
  `OF_WRANGLER_CONFIG_LOADER` remains as an explicit development override.

The child uses the same fixed working directory, cleared environment
allowlist, deadline and output caps as the `cloudflare.config.*` Node
loader. This is a restricted child process, not a security sandbox: the
config is still arbitrary Node code with the invoking user's rights, and
Node mode prints a warning on stderr before evaluating it. TypeScript
support is limited to the erasable syntax Node's type stripping accepts
(enums, namespaces and parameter properties fail).

In worker mode (`--config-sandbox=worker`) the same format evaluates in the
workerd sandbox with no host filesystem, no outbound network and no
inherited environment beyond the allowlist; failures to read files or open
sockets fail closed with `OF_CONFIG_LOADER_FAILED`. Use worker mode for
untrusted code and never run `of check`/`of deploy` on untrusted pull
requests in Node mode. Wrangler configs that rely on Node-only packages or
APIs beyond `defineConfig` fail in worker mode rather than falling back to
Node.

## Behaviors

- **supported / partial** — a normalized setting: parsed, validated, and
  carried into the signed worker-version input or the documented
  dev/artifact pipeline. Partial means the documented strict subset only.
- **CLI build effect** — read by CLI orchestration rather than carried
  as a runtime field. It can execute local commands or decide which
  files are packed, so it is never equivalent to "ignored".
- **accepted but unapplied hint** — accepted for wrangler compatibility
  and then dropped without CLI, scheduling, or runtime effects.
- **rejected / unsupported field** — `OF_CONFIG_UNSUPPORTED_FIELD` (or
  `OF_CONFIG_INVALID` where marked); the deploy fails.

## Migration classification at a glance

| Field | Class | Current behavior |
| --- | --- | --- |
| `build` | CLI build effect | `[build] command` is omitted from the normalized runtime config, but the CLI reads it from a static `wrangler.toml`/`wrangler.json`/`wrangler.jsonc` and runs it through `sh -c` before `of check`, `of build`, `of deploy`, and the initial `of dev` deploy for a non-vite project; `of dev` can run it again for watched rebuilds. `of check` is therefore not side-effect-free for such a project. `cwd` selects an in-project command directory and `watch_dir` scopes dev rebuilds. |
| `placement`, including `placement.mode` | accepted but unapplied hint | accepted and dropped as a whole. Smart Placement and region hints have no scheduling effect and do not change the normalized bundle input. |
| `keep_vars` | control-plane deploy hint | validated as a boolean and omitted from the normalized runtime config; control-plane deploy sends `keepVars: true` so remote-only vars survive, while standalone deploys ignore it. |
| `containers` | normalized runtime setting (partial) | the strict digest-pinned subset is normalized and projected into the worker-version input. This is packaging validation, not proof of a live container deployment or control-plane rollout of this form; see [Containers](bindings/containers.md). |
| `containers[].name`, `containers[].image_build_context`, `containers[].image_vars`, `containers[].rollout`, `containers[].constraints`, `containers[].ssh` | unsupported fields | fail closed with `OF_CONFIG_UNSUPPORTED_FIELD`; nested image build keys do the same. |

## Normalized runtime settings

These top-level keys parse into the normalized worker configuration.
Runtime rows are carried into the signed worker-version input; rows marked
dev-only or bundle-shaping affect only that documented pipeline. "Partial"
means the documented strict subset.

| Key | Behavior | Code location |
| --- | --- | --- |
| `name` | supported — worker name, required for standalone naming | `project_cfg.rs:540` |
| `main` | supported — entrypoint module path | `project_cfg.rs:543` |
| `compatibility_date` | supported — passed through to workerd | `project_cfg.rs:546` |
| `compatibility_flags` | supported — array of strings | `project_cfg.rs:552` |
| `vars` | supported — non-strings keep their JSON type, up to 16 KiB each; control-plane deploy stores them as version-scoped `jsonVars` | `project_cfg.rs:565` |
| `kv_namespaces` | supported — see [KV](bindings/kv.md); per-entry keys `binding`, `id`, `preview_id`, `remote` | `project_cfg.rs:578` |
| `d1_databases` | supported — see [D1](bindings/d1.md); per-entry keys `binding`, `database_name`, `database_id`, `preview_database_id`, `migrations_dir`, `migrations_pattern`, `remote`; `migrations_table` is rejected because migration bookkeeping is control-plane state | `project_cfg.rs:601` |
| `hyperdrive` | supported — see [Hyperdrive](bindings/hyperdrive.md); per-entry keys `binding`, `id`, `database_tenant`, `localConnectionString`, `remote` | `project_cfg.rs:639` |
| `ratelimits` | supported — see [Rate limiting](bindings/rate-limiting.md); `name` + `namespace_id` + `simple.{limit,period}` | `project_cfg.rs:693` |
| `r2_buckets` | supported — see [R2](bindings/r2.md); per-entry keys `binding`, `bucket_name`; `preview_bucket_name` accepted and ignored | `project_cfg.rs:761` |
| `services` | supported — see [Service bindings](bindings/service-bindings.md); `binding`, `service`, `entrypoint` (named entrypoint), `props` (JSON object for `ctx.props`, max 8 KiB); validated at pack | `project_cfg.rs:788` |
| `worker_loaders` | supported — see [Worker loaders](bindings/worker-loaders.md); per-entry key `binding` only | `project_cfg.rs:820` |
| `analytics_engine_datasets` | supported — see [Analytics Engine](bindings/analytics-engine.md); per-entry keys `binding`, `dataset`, `remote` | `project_cfg.rs:821` |
| `mtls_certificates` | partial — client-certificate outbound fetch; per-entry keys `binding`, `certificate_id` (26 lowercase alphanumeric characters); key material never in toml — the provider reads it from the render-inputs credential channel (`mtls-certificates.json`). `env.<binding>.fetch()` relays through `facade-mtls` and the provider, which presents the certificate; redirects pass through unhandled and the egress policy applies. See [mTLS certificates](bindings/mtls-certificates.md) | `project_cfg.rs` `mtls_certificates` arm |
| `pg` | supported — of-native Postgres binding (`binding`, `id`, `endpoint`, `tenant_slug`, `read_only`); credentials never in toml. Control-plane deploy resolves `id` as a plane PG tenant resource name/id; the provider credential payload remains authoritative for endpoint/slug/readOnly. See [PG](bindings/pg.md) | `project_cfg.rs:846` |
| `queues` | supported — see [Queues](bindings/queues.md); `producers` (`binding`, `queue`, `delivery_delay`) and `consumers` (`queue`, `type` (only `"worker"`), `max_batch_size`, `max_batch_timeout`, `max_retries`, `dead_letter_queue`, `retry_delay`, `max_concurrency`) | `project_cfg.rs:875` |
| `unsafe` | partial — `[[unsafe.bindings]]` with `type = "unsafe_eval"` only: `env.<name>` is workerd's `UnsafeEval` object (`.eval`, `.newFunction`, `.newAsyncFunction`, `.newWasmModule`); global `eval`/`new Function` stay blocked in request handlers. Other `type` values fail closed (every other binding kind has a first-class key or no runtime support); other `[unsafe]` keys (`capnp`, `metadata`, …) inject raw workerd/upload structures and are refused | `project_cfg.rs:972` |
| `observability` | partial — Worker Logs gates + head sampling applied by the platform `of-tail` collector: `enabled`/`logs.enabled` `false` renders NO collector (nothing collected); `logs.head_sampling_rate` (or the deprecated top-level `head_sampling_rate` alias; when both are present `logs.*` wins, matching CF's authoritative slot) keeps that fraction of INVOCATIONS whole, decided per invocation (a dropped invocation keeps none of its records; deterministic FNV-1a over `scriptName`+`eventTimestamp`+`durableObjectId`); the rate crosses the signed wire as integer ppm `headSamplingRatePpm` (0..1_000_000 — canonical JSON is safe-integer-only), so effective granularity is 1e-6; `logs.invocation_logs` `false` drops only the outcome record. `[observability.traffic_analytics] collect_paths = true` additionally opts this worker's hostnames into normalized-path traffic analytics (`:id` folding, no query string); absent/false keeps path collection off. The table inherits into `[env.*]` like upstream wrangler (it is NOT in `NON_INHERITABLE_ENV_KEYS`) and an env block deep-merges onto the inherited table, so a top-level `enabled = false` or `logs.invocation_logs = false` stays in force in every named environment unless that environment overrides the exact key. `[observability.logs] request_body_capture = true` additionally opts this worker into masked request-body capture on outcome records (`meta.requestBody`, default off, host kill switch `requestBodyCaptureKillSwitch` overrides); `request_body_max_bytes` bounds captured bodies (default 8192, hard max 16384) and `request_body_mask_contact = false` disables partial email/phone masking (default on) — see `doc/platform/workers-runtime-logs.md`. `traces`, `persist`, `destinations` and other keys fail closed | `project_cfg.rs:991` |
| `flagship` | partial — Flagship feature flags; per-entry keys `binding`, `app_id`, `remote` (`remote` accepted and ignored — no remote/local split; evaluation always uses the propagated app config). App definitions are tenant-level `flagshipApps` on the signed snapshot — standalone supplies them via `flagship.json` (bound-but-undeclared apps get an empty store); see [Flagship](bindings/flagship.md) | `project_cfg.rs:923` |
| `images` | partial — CF Images binding (`env.<binding>`); table keys `binding` and `remote` (`remote` accepted and ignored — no remote/local split; see [Images](bindings/images.md)). `info()` works via in-facade header sniffing; `transform()` runs the vendored jSquash WASM engine (PNG/JPEG/WebP/AVIF/GIF-first-frame/BMP decode, JPEG/PNG/WebP/AVIF encode — coverage details in the binding doc). Renders `wrapped` → `cloudflare-internal:images-api` → the `facade-images` system worker | `project_cfg.rs` `images` arm |
| `k2` | partial — K2 durable event log produce binding; per-entry keys `binding`, `stream`, `remote` (`remote` accepted and ignored). `stream` is the user-side stream name (`[A-Za-z0-9_-]{1,256}`); the 32-hex `streamId` is derived server-side (`of-k2:{tenant}:{name}` standalone; server-minted row platform-side) — routing always uses the signed id. `env.<binding>.send(records)` resolves `{success:true}` or `{success:false,error:{code,retryable}}` and never throws (CF produce contract). Consumption is not a binding — it rides the platform subscription surface | `project_cfg.rs:1095` |
| `send_email` | supported — Email Sending binding; per-entry keys `name` (required), `destination_address`, `allowed_destination_addresses`, `allowed_sender_addresses` (`destination_address` and `allowed_destination_addresses` are mutually exclusive — both set fails closed; every address format-validated; unknown keys `OF_CONFIG_UNSUPPORTED_FIELD`). `env.<name>.send(message)` validates the CF Workers Email Sending contract provider-side (from required, ≥1 of to/cc/bcc, subject required, ≤50 recipients, ≤32 attachments, ≤25MiB total) and resolves `{messageId}` on success or throws an `Error` carrying the CF `E_*` code in `.code`. Restrictions are signed into desired state and enforced on every send. Delivery is NOT self-hosted — the provider `[email]` config selects an adapter: `cf`, `resend`, `smtp`, or `log` | `project_cfg.rs:1179` |
| `secrets_store_secrets` | supported — Secrets Store binding; per-entry keys `binding` (required), `store_id` (optional, CF default `"default"`), `secret_name` (required); unknown keys fail closed. `env.<binding>` is a read-only `SecretsStoreSecret` stub — `get()` resolves to the value served by the bundled `/workerd/secrets-store.js` worker via an `env:<secret_name>` `fromEnvironment` binding. The value resolves from the tenant secret map under the derived `secrets-store:{store_id}:{secret_name}` ref and never enters config text or digest. See [Secrets Store](bindings/secrets-store.md) | `project_cfg.rs:1279` |
| `version_metadata` | supported — Version Metadata binding; table key `binding` (required) only — `id`/`tag`/`timestamp` are version facts, not config. `env.<binding>` is `{id, tag, timestamp}` (`WorkerVersionMetadata`) for the worker's active version: `id` = the content-addressed `versionId`, `tag` = the deploy's `--tag` (`""` untagged), `timestamp` = ISO 8601 record creation (deduped re-deploys keep the first upload's). Rendered as a `json` binding — no shim, no adapter. See [Version metadata](bindings/version-metadata.md) | `project_cfg.rs` `version_metadata` |
| `browser` | partial — Browser Rendering binding; table keys `binding` (required) and `remote` (accepted and ignored — the engine always runs local). `env.<binding>` is the `Fetcher` `@cloudflare/puppeteer` drives (CF `/v1/*` protocol: `launch`/`connect`, `/v1/sessions`, `/v1/history`, `/v1/limits`). Renders a plain service binding → `facade-browser` (`BrowserBinding` entrypoint) → the vendored kitesurf engine worker; `?browser=kitesurf` is the only engine, others fail closed. Not Chromium — see [Browser](bindings/browser.md) | `project_cfg.rs` `browser` arm |
| `ai` | partial — Workers AI binding; table keys `binding` (required) and `remote` (accepted and ignored — inference always relays to the cell's configured upstream). `env.<binding>` is the `Ai` class (`.run(model, inputs)`): chat + embeddings relay to the operator-configured OpenAI-compatible upstream with true SSE streaming. Renders `wrapped` → `cloudflare-internal:ai-api` → `facade-ai` → provider. See [Workers AI](bindings/ai.md) | `project_cfg.rs` `ai` arm |
| `durable_objects` | supported — see [Durable Objects](bindings/durable-objects.md); `bindings[]` with `name`, `class_name`, `script_name` | `project_cfg.rs:1003` |
| `migrations` | supported — `tag`, `new_classes`, `new_sqlite_classes`, `renamed_classes` (`{from,to}`), `deleted_classes`; **`transferred_classes` rejected** | `project_cfg.rs:1062` |
| `containers` | partial — strict digest-pinned subset attached to same-worker SQLite Durable Object classes; see [Containers](bindings/containers.md) and the section below. Image builds, tag-only mutable references, rollout policy, constraints and SSH fail closed | `project_cfg.rs` `containers` arm; `worker_pkg.rs` container assembly |
| `triggers` | supported — `crons` only; see [Cron Triggers](bindings/cron-triggers.md) | `project_cfg.rs:1179` |
| `route` / `routes` | supported — pattern strings or `{ pattern }` → `routeHostnames`; `{ pattern, custom_domain = true }` → `customDomains` (bare FQDN claim, `enabled = false` drops it); `zone_name`/`zone_id`/`previews_enabled` accepted and ignored; `route` and `routes` are mutually exclusive (`OF_CONFIG_INVALID`) | `project_cfg.rs:1591`, `route_to_hostname` `:555` |
| `assets` | supported — see [Static assets](bindings/static-assets.md); `directory`, `binding`, `html_handling`, `not_found_handling`, `run_worker_first`, `base_path` | `project_cfg.rs:1235` |
| `workflows` | supported — see [Workflows](bindings/workflows.md); `name`, `binding`, `class_name`, `script_name`, `limits.steps`, `concurrency.limit`, `default_retention.success_retention`/`.error_retention`, `admission_mode`, `queue_depth_limit` | `project_cfg/workflows.rs` |
| `tail_consumers` | supported — see [Tail Workers](bindings/tail-workers.md); `service` table or legacy string entries; distinct same-tenant already-deployed consumers, deduped, max 16; empty list valid | `project_cfg.rs:1352` |
| `streaming_tail_consumers` | supported — Streaming Tail Workers; per-entry key `service` only; same same-tenant resolution as `tail_consumers`, rendered as workerd `streamingTails` designators so the consumer's `tailStream()` receives the event stream; one channel per consumer | `project_cfg.rs` `streaming_tail_consumers` |
| `limits` | supported — see [Per-worker quotas](quotas.md); `cpu_ms` (1..300000) and `subrequests` (0..10000); other keys rejected | `project_cfg.rs:1393` |
| `connect` | supported (dev-only) — `[{ protocol = "tcp", port, address? }]`, at most 16 entries, `port` 1024..65535, no duplicates, `address` loopback only; any other protocol or key is rejected. `of dev` listens on each port at the dev IP and hands every connection to the Worker's `connect` handler (see [Worker TCP ingress](worker-tcp-ingress.md#local-development-of-dev)). The deploy-facing projection accepts and drops the array; public ports come from control-plane TCP routes | `project_cfg.rs` `load_dev_table_for_env`, `dev/tcp.rs` |
| `dev` | supported (dev-only) — `ip` (loopback only; `localhost` normalizes to `127.0.0.1`, `::1` binds as `[::1]:port`), `port` (1..65535), `host` (extra route hostname registered for the session via `DeployOverrides.hostnames`; must satisfy the route hostname rule), `local_protocol = "http"` no-op. The deploy-facing projection accepts and drops the table, so dev-only keys never fail `of deploy`; `of dev` validates strictly at session start (`parse_dev_table`) where `inspector_*`, `remote`/`experimental_remote` and unknown keys are rejected, `upstream_protocol` must be `http`, and `enable_containers`, `container_engine` and `generate_types` are accepted as no-ops | `project_cfg.rs` `parse_dev_table`, `dev.rs` `DevPorts::alloc` |
| `env` | supported — environment blocks resolved before normalization | `project_cfg.rs:1349`, env resolution earlier in the file |
| `rules` | supported — ordered `{ type, globs, fallthrough? }` module-typing rules (wrangler `Rule` shape, `additionalProperties: false`). Types: `ESModule`, `CommonJS`, `CompiledWasm`, `Text`, `Data`; `PythonModule`/`PythonRequirement` fail closed (no Python runtime). At pack time every gathered file under the rule root evaluates rules in order — user rules first, then the wrangler built-ins (`Text: **/*.txt,html,sql`, `Data: **/*.bin`, `CompiledWasm: **/*.wasm[?module]`), then the extension fallback; a matched non-`fallthrough` rule prunes every LATER rule of the same type (wrangler `parseRules`). The entrypoint is never retyped by a rule | `project_cfg.rs` `normalize_module_rules`; `worker_pkg.rs` `effective_module_rules` |
| `base_dir` | supported — the directory rule globs evaluate against (wrangler `moduleRoot`; default = the `main` directory). Files outside the root are not rule candidates and keep extension-fallback typing. Must be a clean relative dir inside the project (no absolute/traversal/`\\`/`:`) | `project_cfg.rs` `validate_base_dir`; `worker_pkg.rs` `module_root` |
| `alias` | supported — Wrangler module aliasing (`{ "<specifier>": "<path>" }`): exact module-specifier replacements applied during bundling to direct and transitive imports (including `require()`), matching wrangler's exact alias lookup. Targets are local files resolved from the project root with extension probing, confined to the worker directory (no absolute paths, `..` escapes, backslashes, hidden paths or symlinks; violations fail closed with `OF_CONFIG_INVALID` field `alias.<specifier>`). Declaring `alias` with `no_bundle = true` is rejected (`OF_CONFIG_INVALID`, field `alias`) instead of being ignored. `of check --json` surfaces the config code and `details.field` | `worker_pkg/bundle_files.rs` |
| `no_bundle` | supported — `false` (default) bundles `main` + its import graph into one esModule via rolldown (the Rust bundler behind rolldown-vite), matching wrangler's esbuild step: `cloudflare:*`/`node:*` specifiers, bare Node builtins under `nodejs_compat`, and rule-typed files stay external and ship as wire modules; dynamic `import()` code-splits into lazily loaded esModule chunks. Imports under dot-prefixed directories fail closed unless they are inside the dot-directory build root that contains `main`; `.git` and `.of` are never module sources. pnpm's `node_modules/.pnpm` store counts as ordinary dependencies. `true` keeps the directory-scan module table (wrangler's unbundled upload shape) | `project_cfg.rs`; `bundle.rs`; `worker_pkg.rs` `gather_bundled` |
| `find_additional_modules` | supported — when bundling, unimported files matching `rules` under `base_dir` also ship as wire modules (CF default: `true` under `no_bundle`, `false` otherwise; here it must be explicit when bundling is on) | `project_cfg.rs`; `worker_pkg.rs` `gather_bundled` |
| `minify` | supported — forwarded to the bundler's minifier | `bundle.rs` |
| `upload_source_maps` | supported — minified bundled workers emit a hidden source-map v3 document for the entry module. Control-plane `of deploy` uploads it as private version metadata so exception stack traces can be remapped. `false` opts out of generation and upload. Local development log remapping is not implemented. Source maps for lazily imported non-entry chunks are not uploaded yet | `bundle.rs`; `worker_pkg.rs`; control-plane deploy in `of.rs` |
| `keep_names` | supported — forwarded to the bundler (default `true`, like wrangler) | `bundle.rs` |
| `define` | supported — `{ IDENT: "<js expression>" }` identifier replacement at bundle time; values are code snippets, never secrets | `project_cfg.rs`; `bundle.rs` |
| `jsx_factory`, `jsx_fragment` | supported — classic JSX pragma forwarded to the transform (wrangler/esbuild semantics; without them the transform keeps automatic-runtime JSX) | `bundle.rs` |

### Nested keys with runtime or deploy effects

These nested keys are accepted because they change the normalized binding,
route, or deploy input. They are not unapplied hints:

- `kv_namespaces[].id` — carried as the local namespace identifier.
- `d1_databases[].database_id`, `.database_name` — carried as user-side
  identifiers; server-side ids remain server-derived.
- `services[].entrypoint` — becomes the `{ service, entrypoint }` table
  form of `[bindings.service]`; the name is validated at pack
  (`worker_pkg.rs`; see [Service bindings](bindings/service-bindings.md)).
- `services[].props` — becomes the `{ service, props }` table form
  (or joins `entrypoint`); must be a JSON object of at most 8 KiB and is
  rendered into the signed workerd service designator as `ctx.props`.
- `routes[].custom_domain` — merges into the worker's wire `hostnames`
  (standalone: same as `of hostnames add`). Standalone has no DNS/TLS
  pipeline: the operator must point the domain at the of-host listener
  and terminate TLS in front (Caddy/nginx) or serve plain HTTP — same
  responsibility CF assigns to a zone it does not manage. Control-plane
  deploy additionally preserves the route provenance in process: custom
  domains and native `hostnames` are auto-claimable, while plain pattern
  routes must name an already attached `VERIFIED` hostname unless the same
  hostname is also claimable. The remote/standalone wire remains the
  historical merged `hostnames` shape.

### Containers

`[[containers]]` is a partial normalized runtime setting, not an
unsupported key. The minimum declaration accepted by the standalone
packaging path is a digest-pinned image attached to a same-worker
SQLite Durable Object class with a same-worker binding and the isolated
PID-namespace compatibility semantics:

```toml
name = "container-demo"
main = "main.js"
compatibility_date = "2026-04-01"

[durable_objects]
bindings = [{ name = "CONTAINER_ACTOR", class_name = "ContainerActor" }]

[[migrations]]
tag = "v1"
new_sqlite_classes = ["ContainerActor"]

[[containers]]
class_name = "ContainerActor"
image = "nginx@sha256:7fc0fb4af7bf006aeb31aea88069976060f8f0a0a86b667126742cc17f4e31ae"
```

The full field matrix, runtime boundary, and unsupported rollout/build
options are documented in [Containers](bindings/containers.md). In
short: `class_name` is required; the default scheduling policy requires
a digest-pinned `image` and accepts static `instance_type` /
`max_instances`; `scheduling_policy = "durable_object"` instead carries
digest-pinned named `[containers.images]` entries. `name`,
`image_build_context`, `image_vars`, `rollout`, `constraints`, `ssh`,
nested image `dockerfile` / `build_context` / `build_vars`, mutable tag-only
references, and unknown fields fail closed.

`of check` validating this shape means the declaration packed into the
signed version input. It does not pull an image, start a container, or
prove control-plane rollout support for this form. Control-plane deploys and
`of build --format openflare-artifact` currently reject the declaration
rather than omitting it.

## CLI build effects

`[build]` is a CLI orchestration table, not a runtime setting. The
strict normalizer omits it from the signed worker-version input, but
that omission does **not** mean the CLI ignores it. For a plain or
framework project with a static `wrangler.toml`, `wrangler.json`, or
`wrangler.jsonc` that is not already handled by the vite-plugin path,
`of check`, `of build`, `of deploy` and the initial `of dev` deploy run
the command. During a watched `of dev` session it can run again for each
rebuild triggered inside `watch_dir` (or anywhere in the project when
`watch_dir` is omitted):

```toml
[build]
command = "npm run build"
# cwd = "subdir"          # optional, must stay inside the project
# watch_dir = ["src"]     # optional, only used by of dev rebuilds
```

The command runs through `sh -c` with the invoking user's rights before
the rest of validation or packing finishes. In particular, `of check`
can execute project code and write files even though it does not publish
a deployment. Treat a custom build exactly like running the
project's build script yourself; do not run these commands on untrusted
checkouts. `--config-sandbox=worker` evaluates executable configuration
files in a sandbox; it does not sandbox this shell command. A failing
command fails the CLI command. Vite-plugin projects take precedence and do
not use this hook.

The orchestration hook is read directly from the top-level table in those
static files; an env-scoped `[env.<name>.build]` table is not executed by
this hook. A `build` table produced only by `cloudflare.config.*` or
`wrangler.config.*` is normalized away like any other `build` key, but this
path does not execute it as a shell command.

`command` text itself has no runtime representation. It can affect the
artifact only by changing the files subsequently gathered for the pack.

## Accepted but unapplied hints and ignored metadata

The keys in this section do not fail the deploy, but they do not enter
the normalized runtime config or the signed worker-version input either.
Unlike `build`, they have no CLI orchestration effect.

Accepted but unapplied hints:

- `placement`, including `placement.mode` — Cloudflare Smart Placement
  and region hints. The table is dropped as a whole; OpenFlare has no
  placement scheduling semantics for it, and adding or removing it does
  not change the normalized bundle input.
- `tsconfig` — accepted, but not yet wired into the bundler's transform.
- `preserve_file_names` — wire modules keep deterministic
  project-relative names; there is no content-hash naming step for the
  knob to steer.

Ignored metadata and transport fields:

`account_id`, `workers_dev`, `send_metrics`,
`cwd`, `config`, `$schema`, `configPath`, `userConfigPath`,
`topLevelName`, `definedEnvironments`.

`keep_vars` is validated as a boolean and is not part of the normalized
runtime config. Control-plane `of deploy` reads the resolved value and
sends `keepVars: true` on version creation so remote-only vars survive
(local vars still overwrite same-name remote vars). Standalone deploys
ignore it.

Also accepted and then dropped inside supported blocks:

- `hyperdrive[].id` — accepted, never used as an identity.
- `hyperdrive[].localConnectionString`, `hyperdrive[].remote` —
  dev-only keys, dropped by normalization.
- `kv_namespaces[].preview_id`, `.remote` — dropped.
- `d1_databases[].preview_database_id`, `.remote` — dropped.
- `analytics_engine_datasets[].remote` — accepted metadata; remote
  semantics unimplemented, dropped.

## Rejected / unsupported fields

Any other top-level key → `OF_CONFIG_UNSUPPORTED_FIELD`
(`project_cfg.rs:1355`):

```
[OF_CONFIG_UNSUPPORTED_FIELD] <key> is not supported by the OF runtime
```

That includes, non-exhaustively: `ai_search`,
`ai_search_namespaces`,
`pipelines`, `dispatch_namespaces`,
`wasm_modules`, `text_blobs`, `data_blobs`, `migrations_pattern`,
`logpush`, `site`, `preview_id` (top level),
`node_compat`. Inside `routes[]` objects, CF carries `custom_domain`,
`enabled`, `previews_enabled` and zone refs — all handled above;
wildcard `custom_domain` patterns (`*.example.com`) are rejected
(`OF_CONFIG_UNSUPPORTED_FIELD`).

Inside supported blocks the rule is the same — an unrecognized nested
key names the path, e.g. `queues.consumers[0].max_ack`,
`ratelimits[0].simple.burst`, `migrations[0].transferred_classes`.

Normalized keys with no projection into the `of.toml` wire document
are also rejected rather than silently dropped — the projection
whitelist is `CARRIED` in `wrangler_config_to_worker_toml`
(`project_cfg.rs:1585`), the fail-closed check that produced the
"update wrangler_config_to_worker_toml" error shape.

## Changelog

- 2026-12-29: `connect` (wrangler's local-only TCP entries) is accepted.
  `of dev` serves each entry on the dev IP; other commands drop it.
- 2026-12-19: the default Node helper for `cloudflare.config.ts` / `.js`
  is embedded in `of`, content-addressed by exact bytes, and resolves
  `@cloudflare/config` upward from the project config. Fresh installs and
  upgrades no longer depend on a checkout or companion script in that mode.
- 2026-12-19: the `--config-sandbox=worker` driver and its two shims are
  embedded in `of` and materialized as one content-addressed tree, so
  single-file installs no longer depend on companion scripts.
  `@cloudflare/config` resolution for that mode is anchored at the worker
  project rather than the driver's cache location.
- 2026-12-17: split migration classification into CLI build effects,
  normalized runtime settings, accepted-but-unapplied hints, and
  unsupported fields. Documented that `[build] command` can execute
  during `of check`, that `placement` is an unapplied hint, and the
  strict digest-pinned `[[containers]]` packaging subset. Control-plane
  deploys and `of build --format openflare-artifact` now reject that
  declaration rather than omitting it. Also corrected nested-key and
  dev-table classifications that were lumped into the wrong dropped/rejected
  buckets.
- 2026-12-16: `--config-sandbox=worker` now evaluates `wrangler.config.ts`
  / `.js` in the workerd sandbox instead of rejecting it; Node mode emits a
  stderr warning naming the executable config file before evaluation, and
  static wrangler files remain readable in either mode.
- 2026-12-16: the `wrangler.config.ts` / `.js` helper is embedded in
  `of`, content-addressed by exact bytes, and evaluated with a checked
  Node runtime. Fresh installs and upgrades no longer depend on a checkout
  or companion script.
- 2026-12-02: correction — `images.transform()` no longer returns 501;
  the jSquash WASM engine is vendored and the transform pipeline runs
  end to end (decode PNG/JPEG/WebP/AVIF/GIF-first-frame/BMP, encode
  JPEG/PNG/WebP/AVIF). The 2026-11-23 entry below describes the state
  before the engine landed.

- 2026-11-23: `of deploy` / `of check` accept
  `--config-sandbox=worker`, which evaluates the config in a workerd
  dynamic worker (no host FS/network, 5 s wall-clock deadline) and keeps
  validation/conversion in a second isolated worker; `node` remains the default.
  See [config-sandbox-spike.md](config-sandbox-spike.md).
- 2026-11-22: `cloudflare.config.ts` / `.js` (the `cf` CLI programmatic
  format) is now evaluated through Cloudflare's official
  `@cloudflare/config` loader in a restricted Node child process and then
  normalized by the existing wrangler path (one mapping table, not two).
  `--env` doubles as the loader `mode`; `cf-worker` entrypoints are
  rebased onto the worker directory; loader failures map to
  `OF_CONFIG_INVALID` / `OF_CONFIG_LOADER_FAILED` /
  `OF_CONFIG_LOADER_TIMEOUT`. At that point `wrangler.config.*` still
  failed closed. The child process is restricted (fixed cwd, cleared env
  allowlist, timeout, output caps) but **not** sandboxed; see the section
  above.
- 2026-11-21: `tail_consumers` is accepted (table or legacy string
  entries, deduped, max 16) and carried to the signed snapshot as
  resolved same-tenant worker ids; empty lists are ignored.
- 2026-11-21: `streaming_tail_consumers` is accepted (same shape and
  same-tenant rule, rendered as `streamingTails`); both tail lists share
  self-reference, dedupe and 16-cap validation, and a worker on both
  channels is refused rather than double-delivered.
- 2026-11-21 (r2): `[dev]` handling corrected against review — the
  shared normalize path now accepts-and-drops the table (mirroring the
  TS ignore list), so config `wrangler deploy` accepts (`ip =
  "0.0.0.0"`, `inspector_port`, …) can no longer fail `of deploy`.
  `of dev` re-validates it strictly at session start via
  `parse_dev_table` on the env-resolved config: loopback-only `ip`
  (IPv6 `::1` binds as a bracketed `SocketAddr`), `port`, and `host`
  validated against the route hostname rule. `dev.host` now rides
  `DeployOverrides.hostnames` into the deployed worker's routes
  instead of mutating a meta the deploy reloads from disk.
- 2026-11-21: `queues.producers[].delivery_delay` is accepted
  (0–86,400 seconds) as a queue-level default send delay, carried into
  the signed queue binding and applied by `facade-queue` when a send
  omits `delaySeconds`.
- 2026-11-21: `[observability]` review fixes — version identity is now
  derived from the canonical serialized `VersionRecord` instead of a
  hand-maintained field list, so observability (and any future
  version-scoped field) cannot be silently deduped away; head sampling
  is deterministic over real TraceItem fields instead of the
  never-present `traceId`/`spanId`; the table inherits into `[env.*]`
  (removed from `NON_INHERITABLE_ENV_KEYS`) and env blocks deep-merge
  onto it so a top-level `enabled = false` cannot flip back on; the
  deprecated rate alias now yields to `logs.head_sampling_rate`; and
  `VersionRecord` no longer uses `deny_unknown_fields`, so an older
  cell can read state written by a newer build after a rollback.
- 2026-11-20: `of deploy`, `of dev`, and `of doctor` accept `--env` to select Wrangler named environments.
- 2026-11-21: `[dev]` is consumed instead of ignored — `of dev` reads
  `ip`/`port` for the loopback ingress bind (`--listen` still wins, same
  flag-over-config order as wrangler) and registers `host` as a
  forwarded-`Host` hostname for the session. On the `of dev` entry
  `dev.ip` must be loopback: wrangler permits `0.0.0.0` to share a
  session on the LAN, but `of dev` never binds publicly, so a
  non-loopback value is `OF_CONFIG_INVALID` there (same gate as
  `--listen`). Keys naming dev machinery `of` does not implement
  (`inspector_*`, `upstream_protocol`, `remote`, `experimental_remote`,
  `enable_containers`, `container_engine`, `generate_types`) fail closed
  as `OF_CONFIG_UNSUPPORTED_FIELD` on that entry; `local_protocol` is
  accepted only as `"http"`, the sole mode served. `of deploy` accepts
  and drops the table (see the r2 entry above), matching wrangler where
  `[dev]` configures only `wrangler dev`.
- 2026-11-21: `flagship` is supported — `[[flagship]] {binding, app_id,
  remote}` (remote accepted-and-ignored) declares a version-scoped
  binding; the app record lives tenant-side in `flagshipApps` (flag
  edits propagate on the signed snapshot without redeploy) and renders
  as a `wrapped` binding over `cloudflare-internal:flagship` with the
  app config in a `config` json innerBinding. Standalone flag store:
  `flagship.json`; bound-but-undeclared apps synthesize an empty store.
  Admission requires the `flagship` cell capability.
- 2026-11-21: `k2` is supported — `[[k2]] {binding, stream, remote}`
  (remote accepted-and-ignored) declares a produce binding whose
  `send(records)` returns the non-throwing `{success}|{error{code,
  retryable}}` envelope. The stream name validates
  `[A-Za-z0-9_-]{1,256}`; the wire `streamId` (`^[0-9a-f]{32}$`) is
  derived/minted server-side — a client can never supply it. Storage
  is the of-sql K2 append log (per-stream namespace, ≤30-day TTL,
  subscription+lease consume surface on the provider side). Admission
  requires the `k2` cell capability.
- 2026-11-21: `send_email` is supported — `[[send_email]] {name,
  destination_address?, allowed_destination_addresses?,
  allowed_sender_addresses?}` declares a CF Email Sending binding.
  `destination_address` and `allowed_destination_addresses` are
  mutually exclusive at normalize time; all configured addresses are
  validated. The binding name is the resource key (no separate email
  resource row exists); the three restriction fields ride the signed
  desired state and the provider enforces them on every send — the
  signed `write` permission is required to send. Request validation
  follows the CF Workers Email Sending contract (`from` required, at
  least one of `to`/`cc`/`bcc`, `subject` required, ≤50 combined
  recipients, ≤32 attachments, ≤25MiB total, `{email,name}` address
  shapes, custom-header rules) and failures surface the CF `E_*`
  codes — `send()` throws an `Error` with `.code` set and resolves
  `{messageId}` on success. Delivery is pluggable, not self-hosted:
  the provider `[email]` config selects `cloudflare`, `resend`,
  `smtp`, or `log` (test/dev sink) adapters; upstream credentials
  live in provider config/env references, never in desired state;
  every upstream call is timeout-bounded and retryable failures map
  to HTTP 503 vs 502 for non-retryable. Admission requires the
  `email` cell capability.
- 2026-11-23: `images` is supported — `[images] {binding, remote}`
  (remote accepted-and-ignored) declares an Images binding rendered as
  `wrapped` → `cloudflare-internal:images-api` whose inner `fetcher`
  reaches the deny-routed `facade-images` system worker. `info()` runs
  in-facade header sniffing (PNG/JPEG/WebP/GIF/BMP); `transform()` is
  wired end to end but returns 501 `9490` until the jSquash WASM
  engine is vendored — it fails closed rather than passing the source
  bytes through. Source bounds: 64 MiB / 70 MP.
- 2026-11-23: `secrets_store_secrets` is supported —
  `[[secrets_store_secrets]] {binding, store_id?, secret_name}`
  declares a Secrets Store binding rendered as a service binding to
  the per-worker bundled `/workerd/secrets-store.js` worker
  (`SecretsStoreSecret` entrypoint, `{store_id, secret_name}` props).
  `store_id` defaults to `"default"` per CF. `env.<binding>.get()`
  resolves to the value or throws `Secret "<name>" not found` — the
  value resolves from the tenant secret map under the derived
  `secrets-store:{store_id}:{secret_name}` ref and rides an
  `env:<secret_name>` `fromEnvironment` binding, so it never enters
  config text or digest; an unprovisioned ref or a `secret_name`
  mapped to two different refs excludes the worker
  (`skipped_workers`), matching upstream `check_bindings`' one-value-
  per-name invariant at worker scope.
- 2026-11-23: `version_metadata` is supported —
  `[version_metadata] {binding}` declares a `{"type":"versionMetadata"}`
  binding rendered as a `json` binding `{id, tag, timestamp}` of the
  worker's active version (`WorkerVersionMetadata`). `id` = the
  content-addressed `versionId`; `tag` = the deploy's `--tag` (`""`
  untagged, like `wrangler versions upload` without `--tag`);
  `timestamp` = ISO 8601 version-record creation, carried on the wire
  via `activeVersion.{tag,createdAt}` — projected only when the
  version declares the binding so pre-versionMetadata cells never see
  the new fields (their `deny_unknown_fields` would reject the whole
  snapshot; admission is gated on the `versionMetadata` capability
  bit).
- 2026-11-26: `browser` is supported — `[browser] {binding, remote}`
  (remote accepted-and-ignored) declares a Browser Rendering binding
  rendered as a plain service binding to the `facade-browser` system
  worker (`BrowserBinding` entrypoint). `env.<binding>` is the Fetcher
  `@cloudflare/puppeteer` drives: `POST /v1/devtools/browser` acquire,
  `GET /v1/devtools/browser/<id>` WebSocket attach (CDP verbatim),
  `/v1/sessions`, `/v1/history`, `/v1/limits`, `/json/*` passthrough.
  facade-browser owns the per-tenant session registry (keyed on the
  signed `instanceId` props; 4 concurrent / 15 min / 10 min
  keep-alive defaults) and bridges to the vendored kitesurf engine
  worker (`facade-kitesurf-front` → `facade-kitesurf`,
  `third_party/kitesurf`). `?browser=kitesurf` is the only engine —
  `?browser=chromium` and others fail closed with 400. Verified
  end-to-end by `conformance/cases/browser/browser-basic`
  (launch/connect + screenshot PNG golden on real workerd).
