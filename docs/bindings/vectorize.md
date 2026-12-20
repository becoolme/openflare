# Vectorize binding

`env.<NAME>` is the Vectorize binding: `insert`/`upsert` store vectors,
`query` returns nearest matches with metric scores, `getByIds` /
`deleteByIds` address vectors by id, and `describe()` reports index
shape — the GA (v2) API surface from `vectorize.d.ts`.

**Status: Partial** — the full v2 method surface is implemented on an
exact-KNN backend (sqlite-vec `vec0` + f32 blob store). Differences
from Cloudflare are listed under *Known differences*; the wire
contract (`cloudflare-internal:vectorize-api`, `{code,error}` envelope)
matches upstream workerd's shim exactly.

## Wrangler configuration

```toml
[[vectorize]]
binding = "VECTORIZE"
index_name = "docs-index"
```

Native `of.toml` equivalent (the platform derives `indexId` from
`of-vx:{tenant}:{index_name}` — first 26 hex chars of sha256):

```toml
[bindings.vectorize.VECTORIZE]
index_name = "docs-index"
dimensions = 768
metric = "cosine"
```

`dimensions` (`1..=1536`) and `metric` (`cosine` / `euclidean` /
`dot-product`) are required — they are part of the signed index spec.
The index id is server-assigned; a user-supplied `index_id` in desired
state must be exactly 26 lowercase alphanumeric characters.

CF's `wrangler.toml` `[[vectorize]]` accepts `{binding, index_name}`
only — dimensions and metric live on the provisioned index there.
The OF spec is signed at deploy, so `dimensions` and `metric` are
required extra keys here (a documented deviation). Standalone derives
a deterministic local index id at pack time; control-plane deploy
resolves a server-minted index row instead. `remote` is accepted and
ignored, matching the local-dev precedent used by `kv`/`k2`/`images`.

## Control-plane deploy and index management

`of deploy` against a control plane resolves `index_name` through the
plane's Vectorize index rows for the selected team/cell. The CLI validates
the index name, dimensions and metric locally, then verifies that the
existing row has exactly the same immutable dimensions/metric before
submitting a `VECTORIZE` binding. The wire carries the server-minted
`resourceId` plus camelCase `indexName`/`dimensions`/`metric`; deploy never
guesses or auto-creates an index because indexes are independent data-bearing
resources shared across versions.

Indexes are managed with:

```text
of vectorize list
of vectorize create <name> --dimensions <n> --metric <cosine|euclidean|dot-product>
of vectorize delete <name|index-id> [--wait-ms <n>]
```

`create` is idempotent for the same name+spec; the same name with different
dimensions or metric is rejected because those properties are immutable.
`delete` refuses an index referenced by any version. For an unreferenced
index it queues the cell `STORAGE_PURGE` op and waits for completion by
default (10s, configurable up to the plane's 30s long-poll limit). A timeout
does not mean the purge failed — it may still complete asynchronously.
Re-creating an index after deletion receives a fresh per-incarnation id, so
stale vectors are never rebound.

`of vectorize` covers index administration only. Data-plane commands aligned
with wrangler (`insert`, `upsert`, `query`, `get-by-ids`, `delete-vectors`)
and metadata-index commands are blocked on control-plane API design: the
plane currently exposes only the index list/create/delete routes and the
binding template, while the data plane exists only on the runtime binding
wire (`facade-vectorize` to `of-provider`). The CLI rejects those subcommands
with an explicit unavailable error instead of calling invented endpoints. To
exercise an index's data today, use a Worker binding; adding CLI parity
requires first adding resource-scoped data-plane routes to the control
plane and registering `delete-vectors` (like the other destructive delete
commands) for explicit confirmation.

## Using it

```js
export default {
  async fetch(req, env) {
    await env.VECTORIZE.insert([
      { id: "a", values: [1, 0, 0], metadata: { tier: "gold" }, namespace: "n1" },
      { id: "b", values: [0, 1, 0] },
    ]);
    const res = await env.VECTORIZE.query([1, 0, 0], {
      topK: 2,
      namespace: "n1",
      filter: { tier: { $eq: "gold" } },
      returnValues: true,
      returnMetadata: "all",
    });
    return Response.json(res);
  },
};
```

## Behaviour notes

- `query` accepts `{vector}` or `{vectorId}`; `topK` defaults to 5,
  `returnValues` to `false`, `returnMetadata` to `"none"`.
- Scores follow Cloudflare semantics: `cosine` returns the similarity
  in `[-1, 1]` (higher = closer, sorted desc), `euclidean` returns the
  L2 distance (sorted asc), `dot-product` returns the **negative** dot
  product (more negative = closer, sorted asc).
- `filter` supports `$eq` (implicit or explicit), `$ne`, `$lt`, `$lte`,
  `$gt`, `$gte`, `$in`, `$nin` over scalar metadata; `string[]`
  metadata matches a scalar op when any element does.
- `insert` rejects a duplicate id with a typed error; `upsert`
  replaces id, namespace, metadata and values atomically.
- `deleteByIds` is idempotent — unknown ids are ignored and a
  `mutationId` is still returned.
- Mutations are visible immediately; `describe().processedUpToMutation`
  tracks the local mutation sequence (see *Known differences*).

## Limits

| Limit | Value |
|---|---|
| Vectors per `insert`/`upsert` batch | 1000 |
| Vectors per index | 100,000 by default; operator-tunable with `[vectorize] maxVectorsPerIndex` (`1..=10,000,000`) |
| Logical bytes per index | 1 GiB by default; operator-tunable with `[vectorize] maxBytesPerIndex` (`1..=1 TiB`) |
| Vector id | 1–64 bytes |
| Metadata per vector | ≤ ~1 KB; values: string, number, boolean, `string[]` |
| Namespace | ≤ 63 bytes |
| Request body | 8 MiB |
| Serialized `query` / `getByIds` response | 8 MiB |

A `query` whose worst-case expansion (`topK` × dimensions ×
`returnValues`, plus per-match metadata) exceeds the response cap is
rejected with `3015` before the scan runs; actual encoded bytes are
also tracked while matches are built, so an oversized stored row
aborts the response instead of expanding past the cap. Reduce `topK`
or disable `returnValues` (or split a `getByIds` batch) to fit.

Logical index bytes are the stored id, namespace, metadata JSON and f32
vector payload bytes. SQLite pages, indexes and WAL overhead are additional,
and the `vec0` table keeps a second copy of each embedding, so disk use is
roughly twice the logical figure. An `insert` or `upsert` that would leave
the index above either per-index ceiling is rejected atomically with `3014`.
An index created before these ceilings that is already above them keeps
serving queries and deletes; it accepts new writes again once deletes bring
it back under the ceilings. The 1 GiB byte default fits a full
100,000-vector index at 1536 dimensions, so the count ceiling is the
binding limit for realistic indexes.

## Where it runs

The binding renders as a workerd `wrapped` binding over
`cloudflare-internal:vectorize-api` — the upstream workerd shim,
shipped unmodified — whose inner `fetcher` service binding points at
the `facade-vectorize` system worker (`of-config/src/capnp.rs`,
`facade/facade-vectorize.ts`). `indexId` and `indexVersion = "v2"`
ride inner text bindings; signed props (bindingId, workerId,
`namespaceResourceId` = indexId, permissions) pin the index to the
deploy revision. The facade is deny-routed and only receives the ops
the shim posts.

The facade validates the route, strips user-controllable `x-of-*` /
`x-open-compute-*` headers, mints the provider request id, and
forwards to `/internal/bindings/v1/vectorize/<bindingId>/<op>` on the
provider socket — the same BINDING_BACKEND channel as d1/queue/k2.
Non-200 replies carry the `{code:number, error:string}` envelope the
upstream shim translates into `<OP>_ERROR (code = N)` errors.

## Backends

`of-provider`'s `vectorize` store: one SQLite file per index at
`<vectorize.dir>/<tenant>/<indexId>.vec.db`, registered with
sqlite-vec's `vec0` virtual table for the cosine/euclidean fast path
plus an f32-blob side table that owns ids, namespaces, metadata and
values. `dot-product` indexes rank via an exact Rust scan (vec0 has
no dot metric), as do all metadata- or namespace-filtered queries —
recall is always exact. Exact scans stream SQLite rows and retain only a
top-k heap, so candidate memory does not scale with index size. Every op
also runs under the provider operation budget (`operationTimeoutMs`): the
blocking store checks the deadline before starting and periodically while
scanning or applying a batch, dispatch times out the blocking await, and
the deadline is rechecked before the response is serialized inside that
same timed call, so a long exact scan cannot hold the shared dispatch
permits past the budget. `[vectorize] dir`
on the provider config enables the backend; absent → ops fail closed
(`code: 3100`). The same section accepts `maxVectorsPerIndex` and
`maxBytesPerIndex` resource ceilings (defaults in *Limits*).

## Unsupported keys and error shape

- `[[vectorize]]` accepts `binding`, `index_name`, `dimensions`,
  `metric`, `remote` only — anything else →
  `OF_CONFIG_UNSUPPORTED_FIELD` (`vectorize[i].<key>`).
- Missing/invalid `binding`, `index_name` (kebab-case, ≤64 B),
  `dimensions` (`1..=1536`) or `metric` → `OF_CONFIG_INVALID`.
- A binding name colliding with another binding on the same worker →
  `DESIRED_DUPLICATE` (`bindingName`) at snapshot validation.
- At runtime, ops map to typed errors: bad route/body → `3000`,
  oversize body → `3001`, dims mismatch → `3010`, invalid id → `3012`,
  namespace too long → `3013`, per-index count/byte capacity exceeded
  → `3014`, serialized response over the 8 MiB cap → `3015` (HTTP 413;
  reduce `topK`, disable `returnValues`, or split the request),
  duplicate id on `insert` → `3020`, unknown `vectorId` →
  `3030`, permission denied → `3004`, backend unavailable → `3100`,
  spec drift → `3101`, operation budget exceeded → `3059` (HTTP 504;
  an expired batch applies nothing).

## Examples and tests

- `snapshot-protocol/src/compute_desired.rs` — `VectorizeBinding`
  desired model + validation (index id charset, kebab-case name,
  dims/metric bounds).
- `of-local/src/project_cfg.rs` — `[[vectorize]]` normalize (key
  allowlist, dims/metric/index-name validation).
- `of-local/src/worker_pkg.rs` — `derive_index_id`
  (`of-vx:{tenant}:{index_name}` → 26-hex id).
- `of-config/tests/render.rs` —
  `vectorize_binding_renders_wrapped_vectorize_api` (wrapped module,
  `fetcher`/`indexId`/`indexVersion` inner bindings, signed props).
- `facade/test/vectorize.test.mjs` — route validation, identity-header
  strip + mint, `{code,error}` envelope pass-through (5 tests).
- `of-provider/src/vectorize.rs` — backend unit tests: cosine/euclidean
  ordering, negative-dot-product scores, namespace + metadata filters,
  bounded exact top-k selection, insert/upsert/delete/getByIds
  round-trips, per-index count/byte capacity enforcement, response
  byte budget (pre-scan estimate, heap retention, cumulative match
  building, `getByIds` batches), oversized legacy indexes staying
  queryable while growth is refused, and dims/spec-drift fail-closed.

## Known differences from Cloudflare

- **Index deletion requires an explicit storage purge.** A cell that
  configures `[storage_purge.vectorize] dir` (the same directory as
  `[vectorize] dir`) claims `vectorizePurge`; the control plane then
  queues a bounded `STORAGE_PURGE {storage:"vectorize"}` cell op before
  deleting metadata. A cell without that config refuses the delete
  instead of silently orphaning data. Re-created indexes always get a
  new per-incarnation `indexId`, so stale vectors are never rebound.
- **Exact KNN, not ANN.** Recall is 1.0 — a strict superset of the
  recall Cloudflare's approximate index returns. Result *order* and
  score values follow CF's metric semantics exactly.
- **`returnMetadata: "indexed"`** behaves as `"all"`: every stored
  metadata field is filterable. CF indexes only the fields declared on
  the index; we do not model metadata index declarations.
- **Synchronous mutation visibility.** CF applies mutations
  asynchronously (`processedUpToMutation` lags). Here a `mutationId`'s
  effects are visible to the next query — a superset of the contract.
  `describe().processedUpToDatetime` reports `0` (the platform tracks a
  mutation sequence, not a wall clock).
- **No index provisioning API surface in the binding.** The index is
  materialised on first use inside the tenant's signed spec; CF's
  `wrangler vectorize create` REST surface is a control-plane concern,
  not a binding behaviour.
- **`queryById` / `query(vectorId)`** on an unknown id returns a typed
  `code: 3030` error rather than an empty match set.
