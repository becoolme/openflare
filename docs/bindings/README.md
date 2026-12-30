# Binding support matrix

Every binding OpenFlare declares, what serves it, and how closely it
matches Cloudflare. Each row links to a page with the wrangler
configuration shape, the component that runs it, its backends, and every
known difference.

Status tiers (same vocabulary as openorange, adapted to this codebase):

- **Drop-in** — works as on Cloudflare. The documented configuration and
  API surface behave the same; differences are limited to where the data
  lives.
- **Partial** — runs with known differences, listed on the binding's
  page.
- **Unsupported** — the configuration key fails the deploy with
  `OF_CONFIG_UNSUPPORTED_FIELD` (see
  [`docs/wrangler-config.md`](../wrangler-config.md)).

There is no "pluggable" tier: OpenFlare ships fixed backends selected by
host/provider configuration, not per-binding provider plug-ins.

| Binding | Status | Why |
| --- | --- | --- |
| [KV](kv.md) | Drop-in | Full `KVNamespace` surface (get, getWithMetadata, bulk get, put with expiration/metadata, delete, list) on filesystem or Kvrocks. `cacheTtl` drives a bounded process-local read cache, not an edge cache. |
| [R2](r2.md) | Partial | head/get/put/delete/list plus the full multipart chain. Conditional writes (`onlyIf`) depend on the backend (`s3.conditionalWrites`); `jurisdiction`, `storage_class` and other `r2_buckets` keys are rejected. |
| [D1](d1.md) | Partial | workerd's own `d1-api` surface on top of `of-sql` (single-writer SQLite, fs/S3 persistence). An opt-in read-only follower materializes a replica from the object-store chain; `/query` reads can be bookmark-routed to it, while writes and `dump()` stay on the writer. Time Travel is an offline restore command (no online API/UI). `database_id`/`database_name` are user-side identifiers; the real database id is server-derived. |
| [Durable Objects](durable-objects.md) | Partial | SQLite storage (`new_sqlite_classes`, `new_classes` on the same store), alarms, `renamed_classes`/`deleted_classes`, same-tenant `script_name`. `transferred_classes` is rejected; a DO tenant scales to zero only behind the cell controller's safe alarm gate. |
| [Containers](containers.md) | Partial | Strict digest-pinned `[[containers]]` declarations attached to same-worker SQLite Durable Object classes. Standalone packaging and the container-enabled host path are implemented; control-plane rollout of this wrangler/Durable Object form is pending; control-plane deploys and `of build --format openflare-artifact` fail closed, while wrangler image-build keys, mutable tag-only references, rollout policy, constraints and SSH fail closed. |
| [Queues](queues.md) | Partial | Producers and consumers with retries, retry delay, concurrency caps and dead-letter queues on `of-sql`. Queue names are display names; ids are server-derived; delivery is at-least-once through a dispatcher. |
| [Cron Triggers](cron-triggers.md) | Drop-in | `triggers.crons` (5-field expressions) delivered to `scheduled()` at most once per `(worker, version, scheduledTime)`; cron triggers wake a hibernated tenant. |
| [Workflows](workflows.md) | Partial | Vendored Cloudflare engine (miniflare lineage) running as a Durable Object in the tenant workerd. `class_name` must export a `WorkflowEntrypoint` subclass (deploy-time gate); `limits.steps` capped at 100,000. |
| [Cache API](cache-api.md) | Partial | `caches.default` / `caches.open` on a per-tenant, in-memory service. Not persistent; requires `[cache]` in the host config. |
| [Service bindings](service-bindings.md) | Partial | Worker-to-worker bindings inside one tenant: default export or a named `WorkerEntrypoint` via `services[].entrypoint`, with optional JSON `props` (`ctx.props`). |
| [Hyperdrive](hyperdrive.md) | Partial | Postgres wire protocol through the egress layer to `of-provider`'s loopback proxy; credentials never enter the isolate. Requires the `database_tenant` extension key; Postgres only, no MySQL. |
| [PG](pg.md) | Partial | of-native typed HTTP Postgres queries through `facade-pg`; token/endpoint credentials stay provider-side. No wire-protocol `connect()` — use Hyperdrive for driver sessions. |
| [Rate limiting](rate-limiting.md) | Partial | `[[ratelimits]]` with `namespace_id` + `simple.limit`/`period`. Fixed-window counter inside the per-tenant facade worker — per process, not shared across hosts or Workers; `delta` is stricter than Cloudflare's. |
| [Static assets](static-assets.md) | Partial | `assets.directory`/`binding`/`not_found_handling`/`run_worker_first`, content-addressed store; all four `html_handling` modes (Cloudflare resolver semantics); per-deploy caps follow Cloudflare's free plan (20,000 files / 25 MiB each), plus a configurable 512 MiB total guard. |
| [WebSockets](websockets.md) | Partial | HTTP/1.1 upgrade passthrough to workers and Durable Objects. 300 s idle / 4 h max session, 4096 sessions per ingress, 256 per tenant. |
| [Vars and secrets](vars-and-secrets.md) | Partial | string `vars` become `text` bindings; control-plane deploys preserve non-string `vars` as typed `json` bindings (standalone keeps the legacy JSON-encoded-string behavior). Secrets are `of secret put` + `[secrets]` name→ref maps injected as process env vars. |
| [Secrets Store](secrets-store.md) | Partial | `[[secrets_store_secrets]]` / `[bindings.secretsStore.*]` → a service binding to the per-worker bundled `/workerd/secrets-store.js` worker (`SecretsStoreSecret`); `get()` resolves the value through an `env:<secret_name>` `fromEnvironment` binding — the value never enters config. |
| [Workers AI](ai.md) | Partial | `[ai] {binding}` → a `wrapped` binding over `cloudflare-internal:ai-api` reaching `facade-ai` → the provider's operator-configured upstream (`openai`/`openrouter`/`cf-ai-gateway`/`openai-compatible`/`log`). Chat + embeddings, streaming answers flow unbuffered; vision/audio tasks, raw-input overloads and WebSocket inference fail closed. |
| [Vectorize](vectorize.md) | Partial | `[[vectorize]]` / `[bindings.vectorize.*]` → a `wrapped` binding over `cloudflare-internal:vectorize-api` (v2 wire) reaching `facade-vectorize` → per-index sqlite-vec files. Exact-KNN backend; all v2 ops implemented. |
| `ai_search` / `ai_search_namespaces` | Unsupported | Same typed deploy error. |
| [Tail Workers](tail-workers.md) | Partial | `tail_consumers = [{service = "…"}]` → same-tenant `tail` consumers as workerd `tails` designators; `streaming_tail_consumers` → `tailStream` consumers as `streamingTails` designators. Both lists are versioned (rollback restores the consumer set), capped at 16, reject self-targets and dual-channel delivery. Same-tenant only. |
| [Analytics Engine](analytics-engine.md) | Partial | `[[analytics_engine_datasets]]` → a native `analyticsEngine` binding (`writeDataPoint`). Events ingest to a per-tenant socket, spool as JSONL, and flush to canonical Parquet — full fidelity, no sampling; query via DuckDB/ClickHouse. |
| [Worker loaders](worker-loaders.md) | Partial | `[[worker_loaders]]` → a native `WorkerLoader` binding (`get`/`load`, named cache, dynamic entrypoints and Durable Object facets, `WorkerCode.limits` honoured). The tenant supplies all code at runtime; a platform quota bounds live workers per loader. |
| [Unsafe bindings](unsafe.md) | Partial | `[[unsafe.bindings]]` with `type = "unsafe_eval"` only — `env.<name>` is workerd's `UnsafeEval` object (`.eval`, `.newFunction`, `.newAsyncFunction`, `.newWasmModule`); the global `eval`/`new Function` stay blocked in request handlers. Other `type` values and other `unsafe.*` keys fail closed. |
| [Flagship](flagship.md) | Partial | `[[flagship]] {binding, app_id}` → a `wrapped` binding over `cloudflare-internal:flagship`; the app config (tenant-level `flagshipApps` — standalone `flagship.json`) rides a `config` innerBinding so flag evaluation runs in-isolate with CF's local-store semantics. |
| [Images](images.md) | Partial | `[images] binding` → a `wrapped` binding over `cloudflare-internal:images-api` reaching the `facade-images` system worker on a vendored jSquash WASM engine. `info()` and `transform()` work (PNG/JPEG/WebP/AVIF out, GIF/BMP/AVIF in); `/cdn-cgi/image/<opts>/<src>` path transforms and the `cf.image` fetch option are implemented through the same engine (same-origin source only); SVG sources on the two fetch paths sanitize via svg-hush like upstream. Text drawing works on all entry points. Remaining gaps — `hosted.*`, animated output — fail closed. |
| [E-mail sending](send-email.md) | Partial | `[[send_email]]` / `[bindings.send_email.*]` → a `wrapped` binding over `cloudflare-internal:send-email` reaching `facade-email`, which relays through an upstream adapter (`log`/`resend`/`cf`/`smtp`). `send()` resolves `{messageId}` and throws `Error` with `.code` on failure; `destination_address` vs `allowed_destination_addresses` are mutually exclusive. Outbound only — no Email Routing/Email Workers. |
| [K2](k2.md) | Partial | `[[k2]] {binding, stream}` / `[bindings.k2.*]` → a `wrapped` binding over `cloudflare-internal:k2` reaching `facade-k2` → of-sql stream produce. `send()` is non-throwing (`{success}`/`{error:{code,retryable}}`); streamId is server-derived. Produce only — no consume method. |
| [mTLS certificates](mtls-certificates.md) | Partial | `[[mtls_certificates]]` → `env.<binding>.fetch()` through `facade-mtls`; the provider presents the client certificate on the upstream TLS handshake, so the chain and private key never enter the isolate. Desired state carries only the certificate id plus a rotation fence; material rides the provider credential channel. Redirects pass through unhandled and non-public targets are refused unless the operator allowlists them. |
| [Version metadata](version-metadata.md) | Drop-in | `[version_metadata] {binding}` / `[bindings].versionMetadata` → a `json` binding `{id, tag, timestamp}` for the worker's active version; `id`/`timestamp` from the version record, `tag` from `of deploy --tag`. |
| [Browser](browser.md) | Partial | `[browser] {binding}` → a service binding to `facade-browser` (CF `/v1/*` protocol: `puppeteer.launch`/`connect`, sessions/history/limits) over the vendored kitesurf wasm engine — navigation, eval, screenshot, PDF work; it is not Chromium (no GPU/media/fingerprints/service workers). |
| `pipelines`, `dispatch_namespaces`, `wasm_modules`, `text_blobs`, `data_blobs` | Unsupported | Same typed deploy error — the key names the field, e.g. `[OF_CONFIG_UNSUPPORTED_FIELD] pipelines is not supported by the OF runtime`. |

### Non-binding wrangler keys

These keys intentionally do not have binding rows. Their migration classes
differ even though both are omitted from the signed runtime manifest:

| Key | Migration class | Behavior |
| --- | --- | --- |
| `build` | CLI build effect | `[build] command` can execute through `sh -c` even during `of check`; it is not runtime configuration. |
| `placement`, including `placement.mode` | accepted but unapplied hint | accepted and dropped as a whole; Smart Placement and region hints have no scheduling effect and do not change the normalized bundle input. |

The detailed migration classes are pinned down in
[`docs/wrangler-config.md`](../wrangler-config.md).

The definitive list of accepted wrangler keys lives in
[`docs/wrangler-config.md`](../wrangler-config.md); the platform-level
differences that are not tied to one binding live in
[`docs/compatibility.md`](../compatibility.md).
