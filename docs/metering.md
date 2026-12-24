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
| `of_worker_cpu_ms_total` | `cpuMs` |
| `of_worker_cold_starts_total` | `coldStarts` |

Counters are incremented on the platform-trusted path (host ingress proxy,
provider dispatch and the supervisor); worker code cannot write them.

`cpuMs` and `coldStarts` are independent optional fields. The shipper writes
the field only when the worker has the matching series in the scrape; a series
present at zero is a measured zero and serializes as `0`, while a worker with
no series omits the field entirely. Omitting a field never means zero.

Rollout order matters: a control plane whose batch schema predates these
fields rejects the whole batch as unknown input, so the plane must accept
`cpuMs` and `coldStarts` before cells that report them roll out.

## Durable Object metering

The platform wrapper inside each tenant worker keeps per-class
cumulative counters (keyed by worker and Durable Object class only,
never by instance) and the aggregate probe serves them at
`GET /of/do-usage` as `{workerId: {className: counters}}` with the
exact SQL row deltas, KV estimates, alarm rows, and request counts
by kind from the row/request metering. The counters and their
mutators are module-private code in the wrapper entry (nothing is
exported for tenant code to call), and the per-worker probe
authorizes the aggregate call with a per-tenant token carried in
the probe's service-binding props; tenant-reachable module source
carries only the token's SHA-256 hash, never the token itself.
Two further fields estimate billable active duration:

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
      "errors": 3,
      "cpuMs": 42,
      "coldStarts": 1
    }
  ]
}
```

Tenant and version attribution are done **by the control plane** from the
worker row; the cell neither sends nor knows team ids. `cpuMs` and
`coldStarts` appear only when measured for that worker.

## Cold starts

`of-host` emits `of_worker_cold_starts_total{worker_id}`. Every installed
generation initializes the series for each worker it serves. The increment is
`1` when that generation launched with no already-running generation serving
the worker, and `0` when a warm generation for the worker existed at launch
time. The verdict is per worker because one tenant process can serve several
workers: a generation switch is warm for workers already present and cold for
workers added by the new spec. First boots, crash restarts, wakes from
hibernation, and launches that begin only after the old process exited count
every served worker as cold. A durable-object prewarm launch is judged before
the old generation starts draining, so workers already present in the old
generation stay warm even though the warm process installs after the drain.

## Durable Object usage (host-collected)

Separately from the meter batch above, `of-host` collects the Durable
Object counters the platform wrapper reports per generation (#462) at
`GET /of/do-usage` on the private `of-wu-probe` socket:

- The supervisor polls the active generation every 30 s (first poll
  right after install) and folds one final snapshot before SIGTERM:
  bundled into the waitUntil drain probe verdicts, or a standalone
  probe when the waitUntil grace is disabled. Hibernation commits go
  through the same drain path.
- Folding is per generation: only the delta since that process's
  previous snapshot is added to the tenant's cumulative totals, so a
  generation switch neither loses the old generation's final counts
  nor counts them twice. Values are monotonic within one host
  process; a host restart resets them.
- Published on the introspect endpoint as `InstancesView.usage`:
  `{processStartedAtMs, workers: {workerId: {className: counters}}}`
  for the queried worker, counters in the probe's shape (SQL rows
  exact, KV rows estimated, `alarmRowsWritten`, `activeSeconds`,
  `complete`, requests by kind). `activeSeconds` is the cumulative
  union of busy intervals across every generation of this host
  process; `complete` stays `true` only while every folded snapshot
  was complete, so a single busy-instance overflow keeps it `false`.
  Consumers detect a host restart by `processStartedAtMs` changing;
  a generation switch changes neither it nor the totals.
- Prometheus (labels `tenant`, `worker`, `class`):
  `of_host_do_rows_read_total` (SQL read + KV read estimate),
  `of_host_do_rows_written_total` (SQL written + KV write estimate +
  `setAlarm` rows), `of_host_do_requests_total{kind}` (`http`, `rpc`,
  `alarm`, `wsUpgrade`, `wsMessagesIn`),
  `of_host_do_active_seconds_total` (cumulative active duration),
  `of_host_do_usage_complete` (1 complete, 0 after an overflow), and
  `of_host_do_usage_probe_failures_total{kind}` (`poll`, `final`) for
  probes that failed while last-known totals were kept.

Limits: counts accrued after the last successful poll are lost when
a generation crashes or is SIGKILLed at its drain deadline;
`deleteAllCalls` has no known row count and is reported only on the
introspect view. A class marked `complete=false` has a lower-bound
`activeSeconds` total: busy spans past the 256-instance cap were not
counted.

The cell controller consumes `InstancesView.usage` on every report tick
and republishes it per DO class as `resources.durableObjects[workerId][className].usage`:

- Counters are differenced against the previous tick, so a report always
  carries a window delta. A first sighting contributes the current
  cumulative value exactly once (the host starts every class at zero); a
  host restart (`processStartedAtMs` changes) re-baselines every class; a
  counter that goes backwards contributes its new value, never a negative.
- `rowsWritten` folds in one row per `setAlarm()`; KV row estimates stay
  separate (`kvRowsReadEstimated`, `kvRowsWrittenEstimated`) so a consumer
  can tell exact SQL from estimates. `deleteAllCalls` has no row count.
- `activeSeconds` and `complete` pass through when the host publishes them
  and default to `0` / `true` otherwise.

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
- Per-worker CPU is forwarded end to end: the platform tail worker sums the
  trace outcome `cpuTime` of every invocation before any observability gate
  applies and posts the total as a metering sideband, and `of-host`
  accumulates it into `of_worker_cpu_ms_total` (emitted at zero from
  registration, so a measured zero is never confused with an unmeasured
  worker). The pinned workerd build still reports zero CPU in outcome events
  until the measurement in becoolme/workerd#29 reaches a pinned release, so
  reported values are measured zeros in practice until then. `coldStarts` is
  measured.
- Granularity is the scrape interval; two samples for the same worker in one
  tick are summed.

## Tests

```bash
cargo test -p cell-controller --lib meter
```

Covers parsing (labels/escapes), per-worker aggregation, baseline-only first
scrape, counter resets (including optional CPU and cold-start counters),
measured-zero versus unmeasured optional fields, byte-identical failed-push
replay, and `_overflow` skipping.
