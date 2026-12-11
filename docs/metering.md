# Usage metering (cell → control plane)

The runtime reports per-worker **usage deltas** to the control plane so a
platform can bill and budget on real traffic. This channel is out-of-band:
it is **not** part of the signed `compute.desired` snapshot and changes to it
do not change the wire contract.

## Where it runs

`cell-controller` scrapes each `[[pods]]` of-host's Prometheus text
(`GET {base}/metrics`), computes deltas against the previous scrape, aggregates
per worker, and pushes one batch per pod to
`POST {control-plane}/api/internal/clusters/{cell}/of/meter/batch` with the
same scoped cell token as the log shipper. See
[`cell-controller/src/meter.rs`](../cell-controller/src/meter.rs).

| Metric family | Meter field |
| --- | --- |
| `of_worker_requests_total` | `requests` (summed across `status_class`) |
| `of_worker_request_bytes_total` / `of_worker_response_bytes_total` | `requestBytes` / `responseBytes` |
| `of_worker_subrequests_total` | `subrequests.<binding_type>` |
| `of_worker_cron_invocations_total` | `cronInvocations` |
| `of_worker_exceptions_total` | `errors` |

Counters are incremented on the platform-trusted path (host ingress proxy and
provider dispatch); worker code cannot write them.

## Durable Object metering

The platform wrapper inside each tenant worker keeps per-class
cumulative counters (keyed by worker and Durable Object class only,
never by instance) and the aggregate probe serves them at
`GET /of/do-usage` as `{workerId: {className: counters}}` with the
exact SQL row deltas, KV estimates, alarm rows, and request counts
by kind from the row/request metering. Two further fields estimate
billable active duration:

- `activeSeconds`: approximate wall-clock seconds the class's
  instances were active. Per instance a busy counter is incremented
  when `fetch`, an RPC method, `alarm`,
  `webSocketMessage`/`webSocketClose`/`webSocketError` starts or a
  `ctx.waitUntil` promise is registered, and decremented when each
  settles; time while the counter is above zero is accumulated, so
  overlapping work on one instance counts once (the union of
  intervals) and idle time between requests counts nothing.
  Cloudflare bills duration as GB-s at a fixed 128 MB while active,
  so `activeSeconds` times 128 MB is the duration estimate.
- `complete`: `true` unless the busy-instance cap below overflowed.

Only instances that are busy right now are tracked, so the number of
distinct instances, or how often an instance is evicted and woken,
does not matter. At most 256 instances per class may be busy at once;
a busy span that starts while 256 others are busy is not counted and
marks the class `complete=false` for the rest of the generation.

Known divergences from Cloudflare billing:

- workerd's clock only advances on I/O, so CPU-bound spans with no
  I/O can under-report.
- Timers and I/O outside a tracked handler (for example a bare
  `setTimeout` callback, or a promise nobody registered with
  `waitUntil`) are missed.
- A non-hibernatable `ws.accept()` socket is billed by Cloudflare
  for its whole lifetime, but here only its
  message/close/error handlers count (follow-up).

## Provider subrequest counters

Provider binding calls are counted by the provider process, separately from
host ingress requests. Enable its trusted metrics origin explicitly:

```toml
[[meter_sources]]
id = "provider-0"
base = "http://127.0.0.1:9493"
```

Extra sources do not enter host routing, readiness or log delivery. The source
ID and normalized origin must be unique across host pods and extra sources.
Only loopback HTTP origins without credentials, paths, query or fragment are
accepted. Do not configure the same process under two aliases: that would
count its counters twice. Each source keeps its own counter baseline.

This optional field requires a controller that supports `meter_sources`;
older strict config parsers reject it. Upgrade the binary before enabling the
section. Without the provider source, host requests still meter but provider
subrequests do not reach the usage ledger. The definition and real constructor
negative cases are in `contract/definitions/runtime-meter-sources.v1.json`.

## Delta semantics

- The runtime sends **deltas**, never cumulative values.
- A sample lower than the previous one is a **counter reset** (of-host
  restart): its full value becomes the delta.
- Series whose `worker_id` was folded to `_overflow` by the metrics registry's
  cardinality budget are **skipped** (their baseline still advances) and counted
  in `of_cell_meter_overflow_dropped_total`. They are not attributable to a
  real worker.

## Batch contract

```json
{
  "schemaVersion": 1,
  "podId": "of-host-…",
  "bootId": "cell-…-pid",
  "seq": 12,
  "windowStart": "2026-11-26T10:00:00.000Z",
  "windowEnd": "2026-11-26T10:00:10.000Z",
  "entries": [
    {
      "workerId": "w-…",
      "requests": 1200,
      "requestBytes": 812344,
      "responseBytes": 9182331,
      "subrequests": { "kv": 330, "r2": 12 },
      "cronInvocations": 0,
      "errors": 3
    }
  ]
}
```

Tenant and version attribution are done **by the control plane** from the
worker row; the cell neither sends nor knows team ids. `cpuMs` is omitted
(per-worker CPU needs a workerd-side export, see limitations).

## Delivery semantics

- **Commit-on-push**: the previous sample and `seq` advance only after the
  control plane accepts the batch. A failed push replays the same
  `(bootId, seq)` on the next tick; the control plane dedupes by that key, so a
  partially delivered tick never double counts.
- One scrape + one push per pod per tick (default 10 s), body caps, no unbounded
  retry queue.
- Scrape or push failures only move counters; the tenant request path is never
  touched.

## Observability

| Metric | Meaning |
| --- | --- |
| `of_cell_meter_push_total{outcome}` | `pushed` / `scrape_failed` / `push_failed` |
| `of_cell_meter_entries_total` | worker entries accepted by the control plane |
| `of_cell_meter_overflow_dropped_total` | samples skipped because of `_overflow` folding |

## Limitations

- No on-disk WAL yet: the delta baseline is in memory, so a cell-controller
  restart can drop at most one scrape window.
- No per-worker CPU: `cpuMs` is omitted unless a workerd export is added.
- Granularity is the scrape interval; two samples for the same worker in one
  tick are summed.

## Tests

```bash
cargo test -p cell-controller --lib meter
```

Covers parsing (labels/escapes), per-worker aggregation, first-scrape full
value, counter resets, failed-push replay, and `_overflow` skipping.
