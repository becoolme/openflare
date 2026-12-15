# KV

Workers KV namespaces bound to `env.*`, served by `of-provider` through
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

Native `of.toml` equivalent (`examples/standalone-kv-assets/of.toml`):

```toml
[bindings]
kv = { CACHE = "demo-ns" }
```

## Where it runs

- `facade-kv` — a system worker inside the tenant's workerd process,
  exposing the `KVNamespace` entrypoint (vendored from
  `third_party/open-compute`).
- `of-provider` — serves `/internal/bindings/v1/kv/{namespace}/{op}`
  (`op` ∈ `get`, `get-with-metadata`, `get-many`, `put`, `delete`,
  `list`), authorizes every call against the signed `compute.desired`
  snapshot, and owns the data on the configured backend.

## Backends

Selected in `of-provider.toml` (`of-provider/src/config.rs`); `[kv]`
and `[kvrocks]` are mutually exclusive — configuring both is rejected at
startup. With neither configured, KV operations fail closed with
`RESOURCE_UNAVAILABLE`.

| Backend | Config | Notes |
| --- | --- | --- |
| Filesystem | `[kv] dir = "…"` | Layout `<dir>/<tenant>/<namespace>/<sha256(key)>`; `0700` directories, atomic writes; same keyset ordering and pagination as the in-memory implementation. A per-namespace ordered key index (`.index`) makes `list` an index range scan instead of a full directory scan, and a background sweep removes expired entries. |
| Kvrocks | `[kvrocks] url` or `urlEnv` | Any Redis-protocol store; per-command and connect timeouts, one bounded read retry. A separate per-namespace expiry index stores each key's expiry as its score, and a background sweep removes expired index members. |

The filesystem backend keeps `<namespace>/.index`, a small SQLite
database mapping each key to its expiry so `list` can seek to the
requested `prefix`/cursor and stop after `limit` rows. It is derived
from the entry files: a namespace written before the index existed (or
whose index was deleted) is re-indexed on the next `list`, and that
rebuild cost is paid once. An index stamped by a newer release's schema
is refused rather than misread; delete the `.index` file to have it
rebuilt. Expired entries are reclaimed by a background sweep
(`[kv] sweepIntervalMs`, default 60000; `0` disables it, and any
nonzero value must be at least 1000) that removes at
most `sweepBatch` expired entries per namespace per pass (default
1024), so a namespace full of expired keys drains over several passes
instead of blocking one request. A `list` that finds an expired entry
file under an index row still saying it was live unlinks that file
together with the row, so the value never stays on disk unindexed.
The same sweep also reclaims entry files that no index row names — a put
writes its value file before its index row commits, so a failed commit
or a crash in between leaves one. Those files are invisible to `list`
and to expiry reclamation, which walk index rows only. The sweep examines
at most `sweepBatch` entry files per namespace per pass. For namespaces
larger than one batch it keeps a resumable in-process directory stream,
so each pass consumes only its own share of the directory instead of
re-enumerating every entry; after a process restart the scan simply
starts over. At most 32 such streams are retained between passes (one
open directory descriptor each): a namespace whose scan cannot be
retained under that bound drops its stream when the batch ends and
restarts from the beginning on the next pass, resuming instead of
restarting only once a slot is free — a scan already retained is never
evicted mid-cycle to admit a new one, so groups of namespaces rotate
through the slots as their cycles complete instead of repeatedly
restarting each other. Files whose header cannot be read at all are
removed too, since they can never be served.
The Kvrocks backend keeps two sorted sets per namespace: a
lexicographic index for `list` (all members score `0`) and an expiry
index whose score is the key's absolute expiry in milliseconds.
Persistent keys have no expiry-index member, and writes update both
sets in the same transaction as the value hash. A background sweep
(`[kvrocks] sweepIntervalMs`, default 60000; `0` disables it, and any
nonzero value must be at least 1000) walks the
indexes and removes at most `sweepBatch` expired members per namespace
index per pass (default 1024). It also advances a bounded migration scan for
namespaces written by older releases, which had no expiry index: live
expiring members gain their expiry score and members whose hash is
already gone are dropped. A single `list` examines at most 4096 index
members and stops at the binding deadline; if it cannot fill a page
because the index holds an unusually long run of dead members, it
returns retryable `KV_BUSY` rather than scanning the whole index. Dead
members it does see are removed in bounded chunks while the page is
built.
`of_provider_kv_expiry_swept_total` counts reclaimed entries (including
entry files with no index row) and index members on the internal metrics
listener. The filesystem orphan scan also exports
`of_provider_kv_orphan_scan_entries_enumerated_total` (raw directory
entries consumed), `of_provider_kv_orphan_scan_headers_read_total`,
`of_provider_kv_orphan_sweep_duration_ms`, and cursor-wrap observability
through `of_provider_kv_orphan_scan_cursor_wrap_seconds` plus
`of_provider_kv_orphan_scan_last_cursor_wrap_time_seconds`.
`of_provider_kv_orphan_scan_retained_streams` gauges the retained
directory streams after each pass (bounded as above), and
`of_provider_kv_orphan_scan_dropped_total` counts scans dropped at that
bound and restarted on a later pass.

An in-memory provider (`of-provider/src/kv/memory.rs`) exists for unit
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
- Limits (`of-provider/src/limits.rs`): key ≤ 512 B, value ≤ 25 MiB,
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
[OF_CONFIG_UNSUPPORTED_FIELD] kv_namespaces[0].<key> is not supported by the OF runtime (kv_namespaces[0].<key>)
```

## Examples and tests

- `examples/standalone-kv-assets` — KV namespace in a `of.toml` project.
- `examples/standalone-wrangler` — `kv_namespaces` in `wrangler.jsonc`.
- `facade/test/kv.test.mjs` — facade KV contract tests.
- `of-provider/tests/protocol_kv.rs` — provider protocol tests.
- `of-provider/tests/fs_backends.rs` — filesystem backend tests.
- `of-provider/tests/kvrocks.rs` — Kvrocks backend tests.
- `of-provider/tests/kvrocks_list_bound.rs` — bounded `list`/sweep
  behavior against a fake Redis-protocol server.
- `of-provider/tests/kv_memory.rs` — shared keyset/pagination semantics tests.
