# Cloudflare compatibility

OpenFlare runs unmodified `workerd` and normalizes wrangler
configuration into signed deployment manifests. This page is the
platform-level summary; per-binding detail lives in
[`docs/bindings/`](bindings/README.md) and the key-by-key wrangler table
in [`docs/wrangler-config.md`](wrangler-config.md).

> Differential conformance **is automated**: `conformance/run.mjs
> --record` + `conformance/diff.mjs` compare observed responses against
> a real Cloudflare deploy (see
> [conformance/README.md](../conformance/README.md#differential-vs-cloudflare)).
> The rows below are still maintained by hand from the sources cited —
> the suite covers the cases in `conformance/cases/`, not every row here.

## Summary

| Area | Status | Anchor |
| --- | --- | --- |
| Workers modules / service-worker syntax | workerd | runs the real workerd `worker` definition |
| Compatibility dates & flags | workerd | `compatibility_date`, `compatibility_flags` pass through to workerd; generated flags are checked against the pinned binary in CI |
| `node:fs` virtual filesystem | Drop-in | workerd's in-memory VFS (`/bundle` read-only, per-request `/tmp`, `/dev`) under `nodejs_compat` — enablement rules, the module-top-level `/tmp` trap and verification evidence in [node-fs.md](node-fs.md) |
| Dynamic code (`eval` / runtime loading) | Partial | explicit capability bindings only: `unsafe_eval` → [bindings/unsafe.md](bindings/unsafe.md), `worker_loaders` → [bindings/worker-loaders.md](bindings/worker-loaders.md); global `eval`/`new Function` stay blocked in request handlers, non-literal `import()`/`require()` fail the deploy |
| Programmatic `cloudflare.config.ts` / `.js` | Partial | evaluated by Node via `@cloudflare/config` (or `--config-sandbox=worker` in workerd), then normalized like a wrangler file — [wrangler-config.md](wrangler-config.md) |
| Programmatic `wrangler.config.ts` / `.js` | Partial | evaluated by Node through the helper embedded in `of` (or `--config-sandbox=worker` in workerd), then normalized like a static wrangler file; see [wrangler-config.md](wrangler-config.md) |
| KV | Drop-in | [bindings/kv.md](bindings/kv.md) |
| R2 | Partial | [bindings/r2.md](bindings/r2.md) |
| D1 | Partial | [bindings/d1.md](bindings/d1.md) |
| Durable Objects | Partial | [bindings/durable-objects.md](bindings/durable-objects.md) |
| Containers | Partial | [bindings/containers.md](bindings/containers.md) |
| Queues | Partial | [bindings/queues.md](bindings/queues.md) |
| Cron Triggers | Drop-in | [bindings/cron-triggers.md](bindings/cron-triggers.md) |
| Workflows | Partial | [bindings/workflows.md](bindings/workflows.md) |
| Cache API | Partial | [bindings/cache-api.md](bindings/cache-api.md) |
| Service bindings | Partial | [bindings/service-bindings.md](bindings/service-bindings.md) |
| Hyperdrive | Partial | [bindings/hyperdrive.md](bindings/hyperdrive.md) |
| Rate limiting | Partial | [bindings/rate-limiting.md](bindings/rate-limiting.md) |
| Static assets | Partial | [bindings/static-assets.md](bindings/static-assets.md) |
| Inbound TCP (`connect()` handler) | Partial | opt-in per node — [worker-tcp-ingress.md](worker-tcp-ingress.md) |
| WebSockets | Partial | [bindings/websockets.md](bindings/websockets.md), [ingress-websocket.md](ingress-websocket.md) |
| Vars / secrets | Partial | [bindings/vars-and-secrets.md](bindings/vars-and-secrets.md) |
| Tail Workers | Partial | [bindings/tail-workers.md](bindings/tail-workers.md) |
| Flagship (`[[flagship]]` feature flags) | Partial | [wrangler-config.md](wrangler-config.md), [bindings/flagship.md](bindings/flagship.md) |
| Observability (`[observability]` Worker Logs gates + head sampling) | Partial | [wrangler-config.md](wrangler-config.md) |
| Vectorize | Partial | [bindings/vectorize.md](bindings/vectorize.md) |
| Analytics Engine | Partial | [bindings/analytics-engine.md](bindings/analytics-engine.md) |
| E-mail (`send_email`) | Partial | [bindings/send-email.md](bindings/send-email.md) |
| K2 (durable event log) | Partial | [bindings/k2.md](bindings/k2.md) |
| Secrets Store | Partial | [bindings/secrets-store.md](bindings/secrets-store.md) |
| Images | Partial | [bindings/images.md](bindings/images.md) |
| Browser Rendering | Partial | [bindings/browser.md](bindings/browser.md) |
| Version metadata | Drop-in | [bindings/version-metadata.md](bindings/version-metadata.md) |
| PG (of-native typed SQL) | of-native | [bindings/pg.md](bindings/pg.md) |
| Workers AI | Partial | [bindings/ai.md](bindings/ai.md) |
| mTLS certificates | Partial | [bindings/mtls-certificates.md](bindings/mtls-certificates.md) |
| AI Search, Pipelines, Workers for Platforms/dispatch | Unsupported | [wrangler-config.md](wrangler-config.md) |

## Known platform differences

These are not tied to one binding.

- **Resource identity is server-minted.** D1 `database_id`, queue ids,
  DO `uniqueKey`, Hyperdrive binding ids, KV namespaces: the runtime
  derives them (tenant-scoped SHA-256 / HMAC) and the signed
  `compute.desired` snapshot covers the derived values — a worker bundle
  can never name an arbitrary resource id. Cloudflare ids supplied in
  wrangler (`id`, `database_id`, `bucket_name`) are treated as
  user-side display names. (`of-local/src/worker_pkg.rs`)
- **Scale-to-zero is structural, not behavioral.** Idle tenants are
  frozen (workerd process kept, suspended) rather than Cloudflare's
  "always warm" model — first request after an idle period pays a wake
  (`of-host/src/hibernate.rs`). Cron triggers and ingress wake a frozen
  tenant. DO tenants may freeze only while the cell controller supplies a
  fresh safe alarm gate, and due alarms then wake them; without a gate
  they stay resident. Workflow tenants never freeze.
- **Tenancy.** Deployments, bindings and service targets are scoped to
  one tenant. There is no cross-account registry; `script_name` and
  `service` targets resolve inside the same tenant only.
- **No edge network.** One `of-host` is one ingress — no Cloudflare
  global anycast, no edge cache tier for `cacheTtl`, no Smart Placement
  (`placement` is an accepted but unapplied hint).
- **`request.cf` is a whitelist, synthesized from two sources.**
  Inbound `cf-*` headers are stripped and re-injected only when the
  request arrived through the trusted proxy → Cloudflare edge;
  verified upstream values always win. On top of that, the `[geoip]`
  module (default on) resolves the client IP the typed `clientIp`
  policy derived — or the TCP peer itself when no trusted proxy is
  configured — against a local MMDB and fills any field upstream did
  not provide. Emitted today: `country`, `colo`, `httpProtocol`,
  `asn` (JSON number), `asOrganization`, plus the visitor-location
  set `city`, `continent`, `region`, `regionCode`, `metroCode`,
  `postalCode`, `timezone`, `latitude`, `longitude`, `isEUCountry`.
  `colo` has no local source (it names the edge in front, not the
  client) and stays upstream-only; `botManagement` and the `tls*`
  fields stay absent rather than being guessed. The MMDB is the
  merged `NetworkCats/Merged-IP-Data` release — see `[geoip]` in
  `examples/*-of-host.toml` for mirror/disable options and the
  attribution note.

## Known limitations

- **WebSockets**: HTTP/1.1 upgrades only (no HTTP/2 extended CONNECT);
  300 s idle timeout, 4 h max session, 4096 concurrent sessions per
  ingress, 256 per tenant by default, `503`/`ws_capacity` on
  exhaustion. An open socket keeps the tenant's workerd process awake;
  inside it, a Durable Object that uses `ctx.acceptWebSocket()` still
  hibernates natively and keeps its connections. [`docs/ingress-websocket.md`](ingress-websocket.md)
- **Inbound TCP (`connect()` handler)** is opt-in per node (a
  `tcpIngress` port range). `socket.opened.remoteAddress` is
  `undefined`, bytes pass through with no edge TLS termination,
  `startTls()` on inbound sockets is unsupported (as on Cloudflare) and
  there is no UDP ingress. [`docs/worker-tcp-ingress.md`](worker-tcp-ingress.md)
- **Durable Object `transferred_classes` rejected** at deploy
  (`OF_CONFIG_UNSUPPORTED_FIELD`) — deploy cannot infer safe lifecycle
  ordering. Standalone has no control-plane lineage and keeps storage pinned
  to `(tenant, worker, class)`. Control-plane deployments use the explicit
  `of durable-objects transfer` lifecycle command instead. Control-plane
  rename/delete are likewise explicit `of durable-objects rename` / `delete`
  operations rather than deploy replay; rename/delete migrations are supported
  in standalone.
- **DO tenants sleep only behind a safe alarm gate** pushed by the cell
  controller; without one they stay resident. Workflow tenants never
  hibernate. See [do-hibernation.md](do-hibernation.md).
- **Service binding `entrypoint`** (named entrypoints): a missing
  named export fails the publish (generation start) instead of the
  first call; `ctx.waitUntil()` inside named entrypoint classes is not
  tracked by the drain probe.
- **Cache API** is per-host, in-memory, non-persistent. `ignoreMethod`
  is the only `match`/`delete` option, as on Cloudflare.
- **Hyperdrive** is Postgres-only and requires the OpenFlare-only
  `database_tenant` key.
- **Rate limiting** is a per-process fixed window, not shared across
  hosts (Cloudflare's is approximate too, per location). Counters are
  not shared between Workers, and `delta` handling is stricter; see
  [bindings/rate-limiting.md](bindings/rate-limiting.md).
- **R2 `onlyIf`** depends on the backend (`s3.conditionalWrites`);
  `jurisdiction`/`storage_class` rejected. SSE-C works on the S3 backend
  only; the fs/memory backends fail closed with `R2_SSEC_INVALID`.
- **Static assets** caps: 20,000 files and 25 MiB per file (Cloudflare's free-plan limits; overridable with `OF_ASSET_MAX_FILES` / `OF_ASSET_MAX_FILE_BYTES`), plus a 512 MiB total guard by default (Cloudflare documents no total; override with `OF_ASSET_MAX_TOTAL_BYTES`).
  all four `html_handling` modes, with Cloudflare's per-request-form
  candidate order and 307 canonical redirects.
- **Standalone `vars` non-string values arrive as JSON-encoded strings**,
  not typed JSON values. Control-plane deploys preserve them as typed
  version-scoped `jsonVars`.
- **Worker loaders** (`[[worker_loaders]]`): native `WorkerLoader`
  (`get`/`load`) on the pinned workerd fork. The loading worker
  supplies all dynamic code at runtime; `WorkerCode.limits` and
  per-entrypoint `{limits}` are enforced (lower-of-two, bounded by the
  loading worker's own limits group). Live workers per loader are
  bounded by a platform quota (32); there is no per-tenant
  `dispatch_namespaces` counterpart.
- **Tail Workers** (`tail_consumers`): rendered as native workerd
  `tails` designators alongside the platform log collector. The
  consumer must be a different, already-deployed Worker of the same
  tenant, delivery is best effort (events may be dropped and must not
  be used for billing/audit). `streaming_tail_consumers` renders
  streaming `tailStream()` consumers as workerd `streamingTails`
  designators. `TailItem.scriptName` is null
  in standalone workerd (there is no per-script name). See
  [`docs/bindings/tail-workers.md`](bindings/tail-workers.md).
- **Analytics Engine** (`[[analytics_engine_datasets]]`): native
  `writeDataPoint()` ingests into a per-tenant spool that flushes to
  canonical Parquet under `<work>/ae/out/`, mirrored to the object store.
  Full-fidelity storage (no sampling/`_sample_interval`); query with
  `of analytics query <dataset> --sql ...` (single-statement read-only
  SQL over the store, structurally tenant-isolated) or externally via
  DuckDB/ClickHouse `s3(...,'Parquet')`. Partitions older than
  `retentionDays` (default 92) are swept hourly — see
  [Analytics Engine](bindings/analytics-engine.md).
- **D1 migrations are explicit** — `migrations_dir` and `migrations_pattern`
  are accepted on `d1_databases[]` and used by `of d1 migrations apply` for
  discovery; deploy never auto-applies migrations. `migrations_table` remains
  unsupported because the reference plane ledger is control-plane state.
- **Routes**: plain hostnames and `<fqdn>/*` patterns, plus CF
  `custom_domain` entries (`{ pattern = "host", custom_domain = true }` —
  the bare hostname attaches to the worker; `enabled = false` disables).
  Wildcard custom domains and zone management are not carried.
- **Programmatic `cloudflare.config.ts` / `.js`** is evaluated by Node
  through Cloudflare's official `@cloudflare/config` loader, using the
  version-matched Node helper embedded in `of`: the `cf` format is converted
  to wrangler keys and then follows the normal table exactly (no second
  mapping). Requirements and limits: Node >= 22.15 with
  `module.registerHooks` must be installed, and the project must resolve
  `@cloudflare/config`; in this default Node mode no companion loader script
  needs to be installed. `--env` is the config's evaluation `mode` (the
  format has no `[env.*]` blocks and no `[dev]` table); the loader is a
  *restricted* child process (fixed cwd, cleared env
  allowlist, 60 s deadline, capped stdout/stderr) but **not a sandbox** —
  a config file is arbitrary Node code with the invoking user's
  filesystem and network access. `cf-worker` entrypoints are never
  executed by the loader, but `of` still ships projects unbundled, so a
  TypeScript worker entrypoint must be pre-built to JS. Wrangler's own
  `wrangler.config.ts` / `.js` format is evaluated through the
  version-matched helper embedded in `of` by a restricted Node child in
  the default `node` mode; Node >= 22.6 is required and no companion
  script needs to be installed. Node mode prints a stderr warning naming
  the executable config file and warns that project code can access files
  and the network under the invoking user; never run `of check` or
  `of deploy` on untrusted pull requests in Node mode. Independently of
  the config sandbox, a static `[build] command` also runs through `sh -c`
  where the custom-build hook applies, before `of check`, `of build`,
  `of deploy` and `of dev`, so those commands must not run on untrusted
  checkouts either.
  `--config-sandbox=worker` optionally moves both `cloudflare.config.*`
  and `wrangler.config.*` evaluation into a workerd dynamic worker (no
  host FS, no network, 5 s wall-clock deadline) with the same result.
  The worker-sandbox driver and both shims are embedded in `of`, so this
  mode needs no checkout or companion script either; `node` remains the
  default and worker mode fails closed without workerd. The host-side
  driver imports the worker project's `@cloudflare/config` for validation
  and conversion, so worker mode is not a supply-chain sandbox for that
  package.
  [`docs/wrangler-config.md`](wrangler-config.md) ·
  [sandbox design](config-sandbox-spike.md)

## Unsupported bindings

Any unrecognized wrangler key fails the deploy with
`OF_CONFIG_UNSUPPORTED_FIELD` — see
[`docs/wrangler-config.md`](wrangler-config.md) for the full table.
Notable Cloudflare features with no OpenFlare counterpart: AI Search (`ai_search`,
`ai_search_namespaces`), Pipelines, dispatch namespaces
(`dispatch_namespaces`), and the legacy
`wasm_modules`/`text_blobs`/`data_blobs` upload keys (their modern
replacement — `rules` module typing with `Text`/`Data`/`CompiledWasm`
+ full-tree module discovery — is supported).
`[unsafe]` is partially supported: `[[unsafe.bindings]]` entries with
`type = "unsafe_eval"` bind workerd's `unsafeEval` capability; other
`type` values and other `unsafe.*` keys fail closed.

## Error taxonomy

All deploy-time rejections are typed (`of-local/src/project_cfg.rs`):

- `OF_CONFIG_INVALID` — a supported key with a malformed value.
- `OF_CONFIG_UNSUPPORTED_FIELD` — a key OpenFlare does not implement.
- `OF_CONFIG_LOADER_FAILED` — the helper for an executable config format
  could not run, exited non-zero for a reason other than a config-parse
  rejection, or printed an unusable document. In worker-sandbox mode this
  also covers bundling, workerd startup, evaluation and payload-size
  failures.
- `OF_CONFIG_LOADER_TIMEOUT` — evaluating an executable config exceeded
  the child-process deadline (`OF_CF_CONFIG_LOADER_TIMEOUT_MS`,
  default 60 s) or the sandbox's wall-clock deadline
  (`OF_CF_CONFIG_SANDBOX_TIMEOUT_MS`, default 5 s).
- `OF_CONFIG_IO`, `OF_CONFIG_PARSE`, `OF_CONFIG_ENV` — file and
  environment resolution failures.

Runtime failures visible at ingress carry platform codes documented in
[`docs/log-codes.md`](log-codes.md).

## Changelog

- 2026-12-30: corrected stale entries for Workers AI, mTLS, Secrets Store,
  Durable Object and WebSocket hibernation, Cache API options and rate
  limiting. No runtime behavior changed.
- 2026-12-29: inbound TCP for Workers (`connect()` handler) behind a
  per-node `tcpIngress` port range; see
  [worker-tcp-ingress.md](worker-tcp-ingress.md).
- 2026-12-19: the default Node helper for `cloudflare.config.ts` / `.js`
  is embedded in `of`, so fresh installs and upgrades evaluate programmatic
  Cloudflare configs in that mode without a checkout or companion script.
  The helper resolves `@cloudflare/config` upward from the project config.
- 2026-12-19: the `--config-sandbox=worker` driver and both shims are
  embedded in `of`, so fresh single-file installs can use worker mode
  without companion scripts.
- 2026-12-16: `--config-sandbox=worker` evaluates `wrangler.config.ts` /
  `.js` in the workerd sandbox; Node mode prints a stderr warning before
  evaluating executable configs and warns against running `of check` on
  untrusted pull requests.
- 2026-12-16: the `wrangler.config.ts` / `.js` helper is embedded in
  `of` and its Node runtime is checked, so fresh installs and upgrades
  evaluate programmatic wrangler configs without a checkout or companion
  script.
- 2026-11-28: `node:fs` documented and verified end-to-end
  ([node-fs.md](node-fs.md)). The runtime support was already present
  but undocumented and untested — and NOT on by default in practice:
  worker records created without an explicit date default to
  `2024-01-01`, before the implication point, so a deploy that never
  declares `compatibility_date` keeps the module off. The reference
  page pins the exact enablement rules plus the verified VFS contract
  — `/bundle` read-only, `/tmp` scoped to the
  requesting IoContext (invisible across requests AND across the
  module-top-level/request boundary, silently), `/dev` devices —
  and `of-host/tests/workerd_entry_smoke.rs::real_workerd_node_fs`
  joins the external real-workerd e2e suite. Same pass re-verified
  `unsafe_eval` and `workerLoader` against the pinned fork
  vrt-20261125-31ed629 (linux/arm64): all existing smoke assertions
  reproduce exactly, and the loader quota error is now the
  descriptive `worker loader '<name>' cannot load …` shape (the
  generic `internal error` note in worker-loaders.md was corrected).
- 2026-11-23: `of deploy --config-sandbox=worker` (default `node`).
  The worker path evaluates `cloudflare.config.*` in a workerd dynamic
  worker with a caller-enforced 5 s deadline and the same typed error
  mapping; semantics and limits are documented in
  [`config-sandbox-spike.md`](config-sandbox-spike.md).
- 2026-11-22: `cloudflare.config.ts` / `.js` (the `cf` CLI programmatic
  format) is evaluated through Cloudflare's `@cloudflare/config` loader
  and normalized by the same wrangler path; `--env` maps to the loader
  `mode`, `cf-worker` entrypoints are rebased, and the helper is a
  restricted (not sandboxed) Node child process. Loader failures surface
  as `OF_CONFIG_LOADER_FAILED` / `OF_CONFIG_LOADER_TIMEOUT`.
- 2026-11-21: Tail Workers (`tail_consumers`) are supported as native
  workerd `tails` designators; `streaming_tail_consumers` render as
  `streamingTails` designators delivering `tailStream()` events. User
  consumers coexist with the platform log collector. Delivery is best
  effort, consumers must be different same-tenant deployed Workers, and
  a worker can consume one event channel only.
- 2026-11-20: Analytics Engine (`[[analytics_engine_datasets]]` → native
  `analyticsEngine` bindings) ingests `writeDataPoint()` events to a
  per-tenant socket, spools JSONL, and flushes to canonical Parquet
  (`ae/out/<seg>/<dataset>/dt=<date>/part-*.parquet`). Query via
  DuckDB/ClickHouse; no sampling or hosted SQL API yet.

- 2026-11-20: Worker loaders (`[[worker_loaders]]` → native `WorkerLoader`
  bindings, `get`/`load`, named cache, dynamic entrypoints and DO facets)
  are now supported on the pinned forked workerd; the platform bounds live
  dynamic workers per loader.

- 2026-11-20: Re-vendored the compatibility flag schema
  (`of-config/compat/compatibility-date.capnp`) from the pinned workerd
  release in `workerd.lock` and added a CI check that loads every
  generated stable and experimental flag in the checksum-verified pinned
  binary, so a flag the runtime does not know fails the build instead of
  a tenant deploy.
