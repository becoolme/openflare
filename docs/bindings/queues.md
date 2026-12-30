# Queues

Queue producers and consumers backed by `of-sql`, delivered to
`queue(batch, env, ctx)` handlers through a lease-gated dispatcher.

**Status: Partial**

## Wrangler configuration

From `examples/standalone-queue/wrangler.jsonc`:

```jsonc
{
  "queues": {
    "producers": [
      { "binding": "Q", "queue": "e2e-queue", "delivery_delay": 30 }
    ],
    "consumers": [
      { "queue": "e2e-queue", "max_batch_size": 5, "max_batch_timeout": 1 }
    ]
  }
}
```

The native standalone shape is:

```toml
[bindings.queue]
# Legacy plain form: no queue-level default delay.
LEGACY = "e2e-queue"
# Table form with a queue-level default delay, 0..=86400 seconds.
Q = { queue = "e2e-queue", deliveryDelaySeconds = 30 }
```

`delivery_delay` (wrangler) / `deliveryDelaySeconds` (native `of.toml`) is a
queue-level default send delay: a `send()`/`sendBatch()` call that does not
pass its own `delaySeconds` inherits it. The queue-level value only applies
when the caller omits a delay — workerd only emits `X-Msg-Delay-Secs` when
`delaySeconds` is present, so `facade-queue` fills the header with the
queue-level default only when it is absent. An explicit per-message (or
per-batch) `delaySeconds` always wins, including an explicit `0` (which
means "no delay", Cloudflare's documented floor). Values outside `0..=86400`
are rejected at config load.

## Where it runs

- Producer: `env.Q.send(...)` / `sendBatch(...)` go through the native
  workerd `queue` binding into `facade-queue`, then `of-provider`'s
  `/internal/bindings/v1/queue/{bindingId}/{message|batch|metrics}`
  route and `of-sql`'s `QueueBackend` — one SQLite database per queue.
- Consumer: the dispatcher (`of serve` standalone, `cell-controller`
  on a cell) claims batches from `of-sql` inside the same transaction
  as its dispatch lease, posts to `of-host` `/v1/queue/dispatch`, which
  reaches `facade-qconsumer` over `sock-qconsumer-<workerId>` and calls
  the worker's `queue(batch)` handler via `Fetcher.queue()`.
  An idle queue is polled with a read-only backlog hint instead of a
  claim, so it does not write a lease renewal or a WAL segment per tick;
  while work is outstanding the lease is renewed only near its expiry.
  Each queue has its own dispatcher lock, so one slow `of-sql` call does
  not delay the other queues or their settlement.
- Settlement mirrors Cloudflare's per-message precedence: an explicit
  `ack()` remains acknowledged when a later message fails or the handler
  returns an error. `ackAll()` has the same precedence at batch scope --
  the implicit retry of a failed outcome does not resurrect an
  acknowledged batch, while `retry()`/`retryMessages` marks recorded
  before it still retry. Otherwise non-`ok` outcomes or `retryBatch`
  retry the whole batch; `explicitRetries` and
  `retryMessages` retry individual messages (message delay > batch delay
  > consumer `retry_delay`); messages that exhaust `max_retries + 1`
  deliveries move to the dead-letter queue or drop with an audit record.

## Backends

`of-sql` queue storage only. The dispatcher is `cell-controller`'s
lease-gated dispatcher on a cell (at most one per queue per cell) or the
standalone `of serve` loop (1 s cadence).

## Known differences from Cloudflare

- `queue` and `dead_letter_queue` are **display names**. Real queue ids
  are derived at pack time (`sha256("of-q:{tenant}:{name}")[:26]`) and
  covered by the signed snapshot — a client can never name an arbitrary
  queue id. Producers in the same instance that name the same queue
  share it, matching Cloudflare semantics.
- Delivery is at-least-once by construction: a crash between delivery
  and settlement re-delivers after the message lease (~90 s default).
- Message retention is a per-queue policy. OpenFlare keeps the historical
  four-day default for existing queue databases and for queues that do not
  configure a value. The runtime accepts whole-second values from 60 seconds
  through 1,209,600 seconds (14 days), persisted in the queue database. A
  normal row expires when its age from `created_at` reaches the configured
  value. `created_at` is the server enqueue time, not the client timestamp
  and not the first time the row becomes visible; a delayed row can therefore
  expire before its delay elapses. A row forwarded into a dead-letter queue is
  a new normal row there and starts that queue's clock at forwarding time. A
  row in the local dead-message audit table has an independent clock starting
  at `dead_at`, the time it left the live queue. Delivery delay and HTTP-pull
  visibility time do not extend retention.
  Expired rows are purged lazily by `send`, `claim`, `metrics` and HTTP
  consumer operations in the same transaction (bounded to 2,000 rows per
  call), and every read path also filters by the retention cutoff, so
  reducing retention hides newly expired rows immediately and a larger
  expired backlog is never visible or delivered. Cleanup operations that
  remove expired rows, and every retention reconfiguration at its processing
  time, persist the newest expiration boundary in effect before or
  immediately after the change. Rows at or before the boundary stay expired
  even if retention is later increased; the bounded purge may still need
  later operations to remove their bodies, but the boundary is restart-safe
  and does not depend on which rows the purge happened to visit. There is no
  independent queue-storage sweeper.
- Cloudflare does not have a universal four-day maximum. Cloudflare's
  default is four days, paid plans can configure 60 seconds through 14
  days, and free-plan queues are fixed at 24 hours. OpenFlare's runtime
  policy range has no plan distinction. Before moving a
  backlog, compare the source queue's effective retention with the target
  runtime's `messageRetentionMs` metric; do not treat delivery delay as
  retention.
- Backend settlement errors keep the source message leased and apply a
  bounded exponential pause (up to 64 s) before the lane claims more work.
  Only source-queue `ack`/`retry`/`dead-letter` failures pause the lane: a
  failed dead-letter *forward* (the DLQ is a different queue) leaves the
  exhausted message leased for redelivery and does not stall unrelated
  claims.
- Per-batch handler budget is ~55 s inside `facade-qconsumer`
  (`facade/facade-qconsumer.ts`); the dispatch claim TTL sits above it.
  Cloudflare's exact consumer wall-clock limits are not replicated.
- Wire/message bounds mirror the miniflare broker: ≤ 128,000 B per
  message, ≤ 100 messages and ≤ 288,000 B per batch, delay 0–86,400 s,
  content types `text | json | bytes | v8` (`of-sql/src/queue.rs`).
  `delaySeconds` (and the `X-Msg-Delay-Secs` / per-item `delaySecs`
  wire field) follows the documented range: a negative or >86,400 value
  fails the send with a queue error, `0` is the floor and means "no
  delay", and a delayed message's `Message.timestamp` stays the send
  time, so the delivery lag is the applied delay
  (`conformance/cases/queues/queues-basic`).
- Queue-level default delay: `delivery_delay` (wrangler) /
  `deliveryDelaySeconds` (native `of.toml`) rides in the signed queue
  binding and `facade-queue` applies it only when workerd sent no
  `X-Msg-Delay-Secs` header. Explicit `send`/`sendBatch` delays always
  win, including an explicit `0`.
- `sendBatch` is all-or-nothing. The provider validates every item
  (message count, per-message and batch bytes, content type, delay,
  client-supplied id/timestamp) before it renders the single of-sql
  send request, and `of-sql` validates the whole batch before opening
  the transaction. One invalid item rejects the call and enqueues
  nothing, matching the single `sendBatch` promise (a resolved call has
  written the whole batch). See `conformance/cases/queues/queues-batch`.
- `queues.consumers[].type` accepts only `"worker"`, as in wrangler; any
  other value fails closed with `OF_CONFIG_UNSUPPORTED_FIELD`. Attach an HTTP
  pull consumer with `of queues consumer http add` instead.
- `queues.consumers[].max_concurrency` caps in-flight consumer batches
  per queue lane: the dispatcher stops claiming and dispatching while
  `inflight` equals the configured value, so `max_concurrency: 1`
  serializes handler invocations (`cell-controller/src/queue_dispatch.rs`,
  `conformance/cases/queues/queues-batch`).
- Consumer field bounds (validated both at normalize and in the signed
  snapshot): `max_batch_size` 1–100, `max_batch_timeout` 0–60 s,
  `max_retries` 0–100, `retry_delay` 0–86,400 s, `max_concurrency`
  1–1000. `dead_letter_queue` must differ from `queue` and must belong to
  the same tenant. The control plane resolves it within the consumer's
  team; it does not have to be bound or consumed anywhere. The signed
  `compute.desired` validation rejects a target that the snapshot shows is
  bound, consumed or dead-lettered by another tenant, and the dispatcher
  re-checks this before creating a lane. `of-sql` binds each queue to its
  first authenticated tenant: a producer send, consumer claim, or
  dead-letter forward from a different tenant is rejected instead of
  written. A queue written before ownership existed stays unowned until its
  first authenticated write, and an unowned source may only forward
  dead letters into an unowned target.
- An unset `max_concurrency` defaults to 10 in-flight batches on this
  platform (Cloudflare documents "scale to the currently supported
  maximum" instead); the standalone dispatcher runs on a fixed 1 s tick
  inside `of serve`.

## Control-plane CLI operations

Against a control-plane profile, metadata commands are
`of queues list|create|delete`. Data/operations commands are:

```text
of queues update <name|queue-id> --delivery-delay-seconds <n>
of queues send <name|queue-id> [body] [--file <f|->] [--content-type text|json|bytes] [--delay-secs <n>]
of queues stats <name|queue-id>
```

The runtime metric `messageRetentionMs` is the effective retention in
milliseconds. Standalone operators can read it with
`of queue-metrics --root <dir> --queue-name <name> --json`. The control-plane
CLI update command currently exposes `deliveryDelaySeconds` only; that value
does not extend retention. Control-plane retention mutation and migration
validation are gated on the cell advertising `queueMessageRetention` and must
fail closed otherwise; retention stats treat absent `messageRetentionMs` as
unknown.

For that gated path, the cell-op kind is `QUEUE_CONFIG`. Its payload
carries `tenantId`, `queueId` and integer `messageRetentionPeriodSeconds`;
the executor adds the operation id as the wire `requestId` and posts to the
of-sql `/queues/{id}/configure` operation. The wire operation requires the
tenant, matching queue id, request id and retention value and rejects unknown
fields. The scalar write is replay-safe for a retried operation; ordering
distinct configuration changes is the cell-op channel's responsibility. It is
not a tenant-facing endpoint.

Control-plane queue ids are random per incarnation. Creating an existing
name is idempotent while the row exists; after a completed delete, creating
the same name mints a fresh id rather than reopening tombstoned storage.
`delete` is rejected while any worker version references the queue as a
producer binding, consumer target, or dead-letter queue. For an unreferenced
queue it submits a kind-scoped of-sql `DROP` op and waits up to `--wait-ms`
(default 10000, maximum 30000) for the terminal result. A timeout means the
outcome is unknown, not failure; repeating `of queues delete` is the recovery
path because the plane reuses the pending op. New producer/consumer/DLQ
references are rejected while purge is pending.

A positional queue is resolved as a unique team-scoped name or id. `send` is
an asynchronous `QUEUE_SEND` cell op; the CLI waits up to `--wait-ms` (default
10000, maximum 30000) and prints only the terminal result. The plane currently
accepts UTF-8 string bodies even for `contentType=bytes`; the CLI therefore
rejects non-UTF-8 input instead of corrupting binary data. JSON content is
validated client-side. `update` and `stats` are direct APIs, not ops.

Control-plane `of deploy` also translates `queues.consumers` /
`[[queueConsumers]]` into the plane version schema. Queue and dead-letter queue
references may use a unique team-scoped display name or server-minted id; the
CLI resolves them before submission and fails closed on missing or ambiguous
resources. `deadLetterQueue` must differ from `queue`, duplicate consumers are
rejected, and consumer numeric bounds match the plane schema (`maxBatchSize`
1–100, `maxBatchTimeoutMs` whole seconds up to 60000, `maxRetries` 0–100,
`retryDelaySeconds` 0–86400, `maxConcurrency` 1–1000). Deploying a config with
no consumers is authoritative and removes the worker's previous consumers, just
like other version-scoped config.

## Unsupported keys and error shape

- `queues` may only contain `producers` and `consumers` — anything else
  → `OF_CONFIG_UNSUPPORTED_FIELD`.
- Producer entries accept `binding`, `queue`, and `delivery_delay`
  (0–86,400 seconds; anything else, e.g. `max_ack`, →
  `OF_CONFIG_UNSUPPORTED_FIELD`).
- Consumer entries accept only `queue`, `max_batch_size`,
  `max_batch_timeout`, `max_retries`, `dead_letter_queue`,
  `retry_delay`, `max_concurrency` — anything else (e.g. `max_ack`) →
  `OF_CONFIG_UNSUPPORTED_FIELD`.

## Examples and tests

- `examples/standalone-queue` — producer + consumer in one worker with
  `max_batch_size` / `max_batch_timeout`.
- `conformance/cases/queues/queues-basic` — send/sendBatch, delay bounds.
- `conformance/cases/queues/queues-batch` — sendBatch atomicity and
  `max_concurrency` serialization.
- `facade/test/queue.test.mjs` — facade queue contract tests.
- `of-provider/tests/queue_wire.rs`, `of-provider/tests/queue_e2e.rs`
  — provider wire and end-to-end tests.
- `of-sql/tests/queue_tests.rs` — queue backend tests.
- `of-host/tests/delivery_e2e.rs` — dispatch/delivery end-to-end tests.


## HTTP pull consumers

The control plane can attach an HTTP pull consumer to a queue. A queue
cannot simultaneously select a Worker consumer. The cell advertises
`queueHttpPull` when the of-sql executor is available; dead-letter configuration
requires the additional `queueHttpDlq` capability.

`POST /api/v1/cells/{cell}/queues/{id}/consumer/http` accepts
`{"enabled":true,"max_retries":3,"dead_letter_queue":"failed-jobs"}`.
The optional dead-letter queue name resolves within the source team and cell.
A missing target is created automatically. The source cannot target itself.
Set `enabled` to false to remove the consumer.
`POST .../messages/pull` accepts `batch_size` (default 5, maximum 100)
and `visibility_timeout_ms` (default 30000, maximum 43200000).
`POST .../messages/ack` accepts `acks: [{lease_id}]` and
`retries: [{lease_id, delay_seconds}]` (delay 0–86400 seconds).

These management operations return 202 with an `opId`. Fetch
`GET /api/v1/cells/{cell}/ops/{opId}?waitMs=12000` for the completed
result. A pull returns `messages` and `message_backlog_count`.
Messages carry `id`, `lease_id`, `attempts`, `timestamp_ms`,
`metadata["CF-Content-Type"]`, and `body`. Text is UTF-8, JSON and
bytes are base64. V8 messages cannot be decoded by HTTP consumers; a pull
quarantines them one by one instead of failing the batch, forwarding each to
the configured dead-letter queue or, without a target, to the local
dead-message audit table, so a v8 row never blocks later pulls.

Each message has an independent durable receipt. Unsettled messages
become eligible for redelivery when visibility expires. Acknowledging a
stale receipt succeeds with no effect on a newer delivery. Retrying
clears the receipt and applies the requested delay. The default retry
budget allows the original delivery plus three retries; exhausted
messages are forwarded to the configured dead-letter queue. Without a target,
they leave the live queue and enter the local dead-message audit table.
The background sweeper handles visibility expiry without another source pull,
including after a service restart. Dead-letter forwarding preserves body,
content type and original timestamp, with a new delivery budget on the target.
A persistent source outbox retains failed transfers. The target commits a
durable receipt before source removal, preventing re-enqueue after a crash
even if the target message has already been acknowledged. An unavailable
target leaves transfers pending while healthy source messages remain usable.
Changing a consumer configuration waits for pending transfers to finish.

Pull operation replay returns the recorded batch, including an empty
batch, without consuming another batch. Receipts and results persist
with the queue database. Replay records are retained for up to the message
retention window, subject to per-queue bounds of 1,024 result rows and
16 MiB of serialized result data; when either bound is reached the
oldest records are evicted first. Expired receipts and results are
purged lazily in bounded batches. Management operations expire after
one hour.

The console exposes enable/disable, pull, acknowledge and retry actions.
The Rust CLI uses the selected control-plane profile:

```sh
of queues consumer http add jobs --max-retries 3 --dead-letter-queue failed-jobs
of queues pull jobs --batch-size 5 --visibility-timeout-ms 30000
of queues ack jobs --file receipts.json
of queues consumer http remove jobs
```

The management transport uses OpenFlare paths and asynchronous operations.
Cloudflare's pull-consumer reference defines the payload and delivery
behavior: <https://developers.cloudflare.com/queues/configuration/pull-consumers/>.
## Changelog

- 2026-12-17: Corrected the Cloudflare retention comparison and documented runtime-configurable per-queue retention clocks, bounds and operator visibility.
- 2026-12-12: Documented bounded HTTP pull replay retention and lazy receipt cleanup.
- 2026-12-12: Scoped dead-letter targets to the owning tenant in snapshot validation, the dispatcher and `of-sql`.
- 2026-11-29: Documented control-plane queue update, send, stats, asynchronous send semantics, and the UTF-8 body boundary.
- 2026-11-29: Documented control-plane deploy translation for queue consumers, including id resolution, DLQ validation, numeric bounds, and authoritative removal semantics.
