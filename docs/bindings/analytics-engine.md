# Analytics Engine

`env.<binding>` is a native workerd `AnalyticsEngineDataset` — the worker
calls `writeDataPoint({ indexes, doubles, blobs })` and the datapoint is
ingested by the platform's per-tenant Analytics Engine service, spooled,
and flushed to canonical Parquet files.

**Status: Partial** — ingest + full-fidelity Parquet storage; query via
DuckDB/ClickHouse (see below); no adaptive sampling (`_sample_interval`
is always `1`), no hosted SQL API yet.

## Wrangler configuration

```toml
[[analytics_engine_datasets]]
binding = "WEATHER"
dataset = "weather"   # optional — defaults to the binding name (CF behavior)
```

`dataset` must match `[A-Za-z0-9_]{1,256}` — it is emitted as a workerd
service name, an `--external-addr` token and a storage path segment.

## Control-plane deploy

`of deploy` against a control plane translates the normalized binding to a
plane `ANALYTICS_ENGINE` record whose `resourceId` is the logical dataset. The
CLI validates the dataset charset before submission and does not provision or
mutate dataset storage; ingest remains owned by the cell's per-tenant AE
service. If the target cell does not advertise the `analyticsEngine`
capability, the plane rejects the version at admission rather than rendering a
half-wired worker.

Native `of.toml` equivalent:

```toml
[bindings.analyticsEngine]
WEATHER = "weather"
```

## Using it

```js
export default {
  async fetch(req, env) {
    env.WEATHER.writeDataPoint({
      indexes: ["route:/weather"],
      doubles: [req.cf?.latitude ?? 0, req.cf?.longitude ?? 0],
      blobs: [req.headers.get("user-agent") ?? ""],
    });
    return new Response("ok");
  },
};
```

The call is fire-and-forget like Cloudflare's: it resolves `void` and a
failed ingest never throws into tenant code — failures surface as
`of_host_ae_errors_total` metrics and the actor `last_error`, not as
silent fake success. A tenant whose AE socket failed to bind gets an
explicitly degraded launch: `writeDataPoint()` then fails inside
workerd rather than pretending to ingest.

## Where it runs

- Each `analyticsEngine` binding renders to workerd's
  `(name = <binding>, analyticsEngine = "<dataset>")`. workerd copies
  the service-designator name into the event's `dataset` field, so one
  `external` service is emitted per distinct dataset; all of them
  resolve via `--external-addr` to the tenant's single AE unix socket.
- The socket is bound once per tenant actor (like the Cache API socket)
  and chowned to the tenant's workerd uid/gid — cross-tenant writes die
  on EACCES. Tenant identity is the socket; the wire carries no
  authentication and none is needed.
- workerd POSTs one `AnalyticsEngineEvent` JSON body
  (`{accountId, dataset, schemaVersion, index1, timestamp, double1..20,
  blob1..20}` — Int64s as decimal strings, `Data` fields as byte
  arrays) to `https://fake-host/` over that channel.
- The binding is `$experimental`-gated upstream; the platform derives
  `--experimental` automatically when any worker declares one.

## Backends

Accepted events append as raw JSON lines to a bounded per-tenant spool,
then flush to Parquet. Spool overflow answers `503` (observable loss,
never fake 2xx); a crash leaves `.flushing` claims that the next flush
recovers. A live `.jsonl` is never renamed over an existing `.flushing`
claim: the older claim drains first and the live file waits for the next
pass. Appends, claim renames and tail restoration share one write lock,
so an acknowledged line cannot be renamed away mid-write or interleave
with a restored tail. Layout:

```
<work>/ae/spool/<seg(tenant)>/<dataset>.jsonl        # crash-recoverable buffer
<work>/ae/out/<seg(tenant)>/<dataset>/dt=<YYYY-MM-DD>/part-<digest>-<n>.parquet
```

Partitioning is bounded on purpose: the event `timestamp` is
tenant-controlled (workerd stamps `Date.now()`, but a hand-crafted
socket peer can send anything `> 0`), so an event outside
`now - 92 days .. now + 2 days` lands in the single `dt=_invalid`
bucket instead of minting an arbitrary `dt=` directory (a 21 MiB spool
would otherwise be enough to create ~100k directories — inode DoS —
and break the `dt=*` glob contract). Data is preserved, never dropped.
Even inside the window a single flush pass writes at most 128
partitions; the overflow days merge into `dt=_invalid`. One day is
split into `MAX_ROWS_PER_PART` (1M row) parts, and one pass decodes at
most 32 MiB of a claim — the unread tail is appended back to the spool
and continues on the next tick, so a large backlog costs ticks, never
memory or ingress latency (flush runs on the blocking pool).

All `spool/` and `out/` levels are `0700`, set explicitly (never left
to the process umask). A directory left wider by an older release is
narrowed on first use, so an upgrade neither fails every append nor
keeps the old mode.

Schema: `tenant Utf8`, `dataset Utf8`, `ts Timestamp(ns, UTC)`,
`index1 Utf8?`, `_sample_interval Int64` (constant `1` — storage is
full-fidelity, so CF-shaped queries referencing it run verbatim),
`double1..20 Float64?`, `blob1..20 Utf8?`.

Canonical data is engine-neutral Parquet — any tool that reads Parquet
queries it:

```sh
# Standalone: DuckDB over the local part files
duckdb -c "SELECT blob1, avg(double1) AS v
           FROM 'work/ae/out/*/weather/dt=*/part-*.parquet'
           GROUP BY 1 ORDER BY 2 DESC"
```

```sql
-- Platform: ClickHouse table function over synced object-store copies
SELECT blob1, avg(double1) AS v
FROM s3('https://<bucket>/ae/<seg>/<dataset>/dt=*/part-*.parquet', 'Parquet')
GROUP BY 1
```

## Object-store sync (durability)

When an object-store backend is configured (the `[placement]` store —
the cell's one object store), every of-host pod runs a bounded sync
loop that lifts immutable parquet parts into the store under the
byte-identical key layout `ae/<seg>/<dataset>/dt=<day>/<part-name>`:

- One pass per minute (final pass on graceful shutdown), at most 64
  files per pass — a large backlog costs passes, never memory.
- Parts are content-derived and immutable once renamed into place, so
  upload is idempotent: the loop HEADs each unseen part and uploads
  only the missing ones. A crash anywhere just re-heads next pass; a
  rewritten part (same bytes, content-derived name) needs no compare.
- Upload failures are logged + counted
  (`of_host_ae_sync_errors_total`) and retried next pass; parts over
  256 MiB are skipped with `of_host_ae_sync_oversize_total` rather
  than buffered in memory.
- Local part files are kept after upload — they are the read cache
  until TTL/compaction lands.

This is both the durability story (pod-local disk loss no longer loses
accepted events) and the shared-copy prerequisite for the query path:
in a multi-pod cell each pod writes only its own events, so aggregating
per pod and merging would be wrong; queries must run over one shared
copy.

## SQL query proxy

`of analytics query <dataset> --sql <text>` (or `--file`/stdin) runs a
read-only SELECT over the object-store mirror:

```sh
of analytics query weather --sql \
  "SELECT blob1, avg(double1) AS v FROM weather GROUP BY 1 ORDER BY 2 DESC"
```

The plane enqueues an `AE_QUERY` cell op; the cell's DataFusion engine
reads parquet straight from the object store (ranged reads — no full
part downloads) and returns rows inline (JSON). Boundaries:

- Exactly one plain SELECT per query — no DDL, DML, multi-statement,
  or table-valued functions. SQL ≤ 16 KiB.
- Tenant isolation is structural: only the tenant's own dataset prefix
  is ever registered, so cross-tenant table names fail as unknown
  tables. The table name in SQL is the dataset name. Table-valued
  functions (for example `read_parquet(...)`) are rejected anywhere in
  the statement, including nested subqueries, CTEs and set-operation
  arms, because they would resolve against the engine registry instead
  of the tenant table. The tenant id (`[A-Za-z0-9_-]{1,64}`) and
  dataset name (`[A-Za-z0-9_]{1,256}`) are strict path-safe segments,
  and the object-store adapter refuses any read or listing outside the
  tenant dataset prefix.
- 30 s wall-clock deadline shared across planning and execution; output
  capped at 10k rows / 1 MiB with an explicit `truncated` flag — never
  silent. Intermediate executor state (aggregation hash tables, sort
  buffers) is bounded by a per-query 128 MiB memory pool — exhaustion
  fails the query, never the cell. Outcomes and wall-clock seconds are
  counted in `of_cell_ae_query_total` / `of_cell_ae_query_seconds_total`
  by outcome (`ok|failed|timeout`).
- Pure read: ops are not journaled, re-execution on redelivery is safe.
- The cell needs `[objstore]` configured (same backend shapes as
  of-host `[placement]`); cells without it leave ops PENDING rather
  than faking outcomes.
- The parquet schema is declared statically (identical to the writer's)
  — no per-query schema inference cost.
- Execution isolation: queries never occupy the serial cell-ops loop —
  each spawns into its own task (cap 2 concurrent; saturated ⇒ the op
  stays PENDING for a later tick) and acks independently, so a 30 s
  query cannot stall writes or other ops behind it. Worst-case query
  memory is bounded: 2 concurrent × 128 MiB pool = 256 MiB. Same-op
  redelivery while running is deduped by the in-flight set; a failed ack
  post re-enables retry on the next pull (same semantics as inline ops).

Freshness is bounded by the flush interval plus the sync interval
(order of minutes) — the proxy answers over the mirrored copy, not the
live spool.

Hourly/daily rollups and compaction of small part files are follow-up
work — the layout is stable so queries written today keep working.

### Retention

Day partitions expire after `[analyticsEngine] retentionDays` (default
**92**, CF's ~3-month semantics; clamped to [1, 3650]). An hourly
sweeper deletes expired `dt=YYYY-MM-DD` partitions both from the local
`ae/out/` tree and from the object-store mirror — pod disk and store
cost stay bounded by the window. Rules:

- Only well-formed `dt=YYYY-MM-DD` names are eligible. `dt=_invalid`
  is never auto-deleted (operator-managed) — neither is anything
  unparseable (fail closed).
- The boundary is strict: a partition is deleted only when its day is
  strictly before `today(UTC) - retentionDays`.
- Sync/retention races self-heal: a part uploaded for an expired day
  after the sweep passed is deleted by the next hourly pass.
- Deletions are counted in
  `of_host_ae_retention_deleted_total{location=local|store}`; sweep
  errors in `of_host_ae_retention_errors_total`.

## Known differences from Cloudflare

Identical to Cloudflare (enforced by workerd itself, same code):

- ≤ 20 `doubles`, ≤ 20 `blobs`, ≤ 1 `index` per call — `TypeError`.
- `indexes[0]` ≤ 96 bytes; cumulative blob bytes ≤ 16000 — `TypeError`.
- ≤ 250 `writeDataPoint` calls per invocation — the fork's
  `OfLimitEnforcer::newAnalyticsEngineRequest` mirrors CF's fixed cap
  and throws `Too many Analytics Engine data points.` on the 251st.

Deliberate differences:

- `dataset` charset `[A-Za-z0-9_]{1,256}` — matches CF's documented
  binding-dataset charset (`[A-Za-z0-9_]`); the 256 cap is our bound
  (the value is also a path segment and service token).
- `remote` accepted but has no effect.
- No adaptive sampling/extrapolation: aggregations are exact.
- Retention defaults to CF's ~3-month semantics (92 days,
  operator-configurable); compaction is follow-up work.

## Unsupported keys and error shape

- `analytics_engine_datasets[]` accepts `binding`, `dataset`, `remote` —
  anything else → `OF_CONFIG_UNSUPPORTED_FIELD`
  (`analytics_engine_datasets[0].<key>`).
- Missing/non-string `binding` → `OF_CONFIG_INVALID`
  (`analytics_engine_datasets[0].binding`); a `dataset` outside
  `[A-Za-z0-9_]{1,256}` → `OF_CONFIG_INVALID`
  (`analytics_engine_datasets[0].dataset`). The same charset is
  re-checked at desired-state validation and again at the ingest
  socket (defense in depth — it becomes a path segment).
- A binding name colliding with another binding on the same worker →
  `DESIRED_DUPLICATE` at snapshot validation.
- A malformed event body (wrong types, oversized, missing
  `dataset`/`timestamp`) → `400`; spool over its byte cap → `503` —
  both count in `of_host_ae_errors_total`, never a fake 2xx.
- A cell not claiming the `analyticsEngine` capability bit is never
  assigned a dataset binding — the deploy is rejected at admission,
  not half-rendered.

## Examples and tests

- `of-host/src/ae.rs` — wire-shape decode (capnp Int64-as-string,
  `Data` byte arrays), reject paths, spool cap, Parquet roundtrip,
  append/flush/recover lifecycle, retained-claim precedence over a live
  spool, partition-window bounds, the per-pass byte budget + tail restore,
  and 0700 dir creation/healing
  (including the listener-created tenant dir that used to block every
  append).
- `of-config/tests/ae_emit.rs` — binding + per-dataset external
  service + `--external-addr` emit, missing-address fail-closed,
  multi-dataset and shared-dataset render.
- `of-host/tests/ae_smoke.rs` — gated real-workerd end to end:
  `writeDataPoint` → socket → spool → Parquet → Arrow column asserts
  (`OF_WORKERD_BIN`, registered in `scripts/ci-real-workerd.sh`).
- `of-local/src/project_cfg.rs` — `[[analytics_engine_datasets]]`
  vectors (default dataset name, charset, unknown-key fail-closed).
