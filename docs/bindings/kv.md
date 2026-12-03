# KV

Workers KV namespaces bound to `env.*`, served by `vrt-provider` through
the vendored `KVNamespace` facade entrypoint.

**Status: Drop-in**

## Wrangler configuration

From `examples/standalone-wrangler/wrangler.jsonc`:

```jsonc
{
  "kv_namespaces": [
    // no `id` — standalone derives the namespace from the binding name
    { "binding": "CACHE" }
  ]
}
```

Native `vrt.toml` equivalent (`examples/standalone-kv-assets/vrt.toml`):

```toml
[bindings]
kv = { CACHE = "demo-ns" }
```

## Where it runs

- `facade-kv` — a system worker inside the tenant's workerd process,
  exposing the `KVNamespace` entrypoint (vendored from
  `third_party/open-compute`).
- `vrt-provider` — serves `/internal/bindings/v1/kv/{namespace}/{op}`
  (`op` ∈ `get`, `get-with-metadata`, `get-many`, `put`, `delete`,
  `list`), authorizes every call against the signed `compute.desired`
  snapshot, and owns the data on the configured backend.

## Backends

Selected in `vrt-provider.toml` (`vrt-provider/src/config.rs`); `[kv]`
and `[kvrocks]` are mutually exclusive — configuring both is rejected at
startup. With neither configured, KV operations fail closed with
`RESOURCE_UNAVAILABLE`.

| Backend | Config | Notes |
| --- | --- | --- |
| Filesystem | `[kv] dir = "…"` | Layout `<dir>/<tenant>/<namespace>/<sha256(key)>`; `0700` directories, atomic writes; same keyset ordering and pagination as the in-memory implementation. |
| Kvrocks | `[kvrocks] url` or `urlEnv` | Any Redis-protocol store; per-command and connect timeouts, one bounded read retry. |

An in-memory provider (`vrt-provider/src/kv/memory.rs`) exists for unit
and integration tests only — it is not selectable from the daemon
config.

## Known differences from Cloudflare

- `kv_namespaces[].id`, `preview_id` and `remote` are accepted. `id`
  becomes the namespace identifier in the local store — a Cloudflare
  resource id is never contacted. With no `id`, the namespace is derived
  from the binding name.
- `cacheTtl` on `get` / `getWithMetadata` (>= 30 seconds) drives a
  bounded process-local read cache in the KV facade. It is not the
  distributed Cloudflare edge cache: entries are per facade process,
  invalidated by writes through that process, and disappear on restart.
  A cached value and its metadata expire at the earlier of the key’s stored
  expiration and the read cache deadline.
- API surface: `get`, `getWithMetadata`, bulk `get` (up to 100 keys),
  `put` (`expiration`, `expirationTtl`, `metadata`), `delete`, `list`
  with a signed, TTL'd cursor.
- Limits (`vrt-provider/src/limits.rs`): key ≤ 512 B, value ≤ 25 MiB,
  metadata ≤ 1024 B, `list` `limit` ≤ 1000, bulk get ≤ 100 keys and ≤
  25 MiB of response, `expirationTtl` ≥ 60 s, `expiration` ≥ now + 60 s.

## Control-plane CLI data operations

Against a control-plane profile, namespace metadata commands remain available
as `of kv namespace list|create|delete`. Namespace data operations are:

```text
of kv key list (--namespace-id <id> | --namespace <title|id>) [--prefix <p>] [--cursor <c>] [--limit <n>] [--wait-ms <n>]
of kv key get|delete <key> (--namespace-id <id> | --namespace <title|id>) [--wait-ms <n>]
of kv key put <key> [value] (--namespace-id <id> | --namespace <title|id>) [--path <f|->]
                             [--expiration <unix-s>] [--expiration-ttl <s>] [--metadata <json>]
```

`--namespace` accepts a unique title or the server-minted id and fails closed
when the title is ambiguous. Data operations are asynchronous cell ops in the
plane; the CLI waits for a terminal result (`--wait-ms`, default 10000, maximum
30000) and prints that result as JSON. If the wait times out, the outcome is
unknown and a write may still complete later.

Values are UTF-8 text at the plane API boundary. Inline values are convenient
for small public data; use `--path` or stdin for large or sensitive values.
Stdin/file input is preserved exactly. The control-plane op channel accepts at
most 1 MiB per value, lower than the 25 MiB runtime-binding ceiling.

Bulk data operations are available as:

```text
of kv bulk put [json-file|-] (--namespace-id <id> | --namespace <title|id>) [--wait-ms <n>]
of kv bulk delete [json-file|-] (--namespace-id <id> | --namespace <title|id>) [--wait-ms <n>]
```

Input comes from the optional JSON file, or stdin when it is omitted or `-`.
Bulk put input is an array of 1-1000 objects. Each object must contain string
`key` and `value` fields and may contain `expiration`, `expirationTtl`, or
`metadata`; other fields are rejected. `expiration` and `expirationTtl` are
mutually exclusive, TTLs must be at least 60 seconds, metadata must be an
object of at most 1024 serialized bytes, and duplicate keys are rejected. Each
value is at most 1 MiB and decoded values across the batch are at most 8 MiB.
Those are the cell op-channel budgets; the current plane admin API also caps
each serialized JSON request at 1 MiB, and the CLI rejects larger op requests
before submission. The practical bulk size is therefore lower than 8 MiB until
the plane ingress budget is raised.
Example:

```json
[
  { "key": "bulk-a", "value": "value-a", "expirationTtl": 60 },
  { "key": "bulk-b", "value": "value-b", "metadata": { "batch": "one" } }
]
```

Bulk delete input is an array of 1-1000 key strings or objects containing only
a string `key` field, for example:

```json
["bulk-a", { "key": "bulk-b" }]
```

Both bulk operations are asynchronous cell ops with the same bounded `--wait-ms`
semantics as single-key operations. Successful results are `{ "stored": n }`
or `{ "deleted": n }`. The plane validates the complete batch before writing,
but once backend writes begin a later backend failure can still leave a partial
batch; callers should treat the operation as non-atomic and verify or retry
safely after a failure or timeout.

## Unsupported keys and error shape

Any `kv_namespaces[]` key other than `binding`, `id`, `preview_id` and
`remote` fails the deploy:

```
[VRT_CONFIG_UNSUPPORTED_FIELD] kv_namespaces[0].<key> is not supported by the VRT runtime (kv_namespaces[0].<key>)
```

## Examples and tests

- `examples/standalone-kv-assets` — KV namespace in a `vrt.toml` project.
- `examples/standalone-wrangler` — `kv_namespaces` in `wrangler.jsonc`.
- `facade/test/kv.test.mjs` — facade KV contract tests.
- `vrt-provider/tests/protocol_kv.rs` — provider protocol tests.
- `vrt-provider/tests/fs_backends.rs` — filesystem backend tests.
- `vrt-provider/tests/kvrocks.rs` — Kvrocks backend tests.
- `vrt-provider/tests/kv_memory.rs` — shared keyset/pagination semantics tests.
