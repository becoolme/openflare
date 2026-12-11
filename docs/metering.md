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
  exact, KV rows estimated, `alarmRowsWritten`, requests by kind).
  Consumers detect a host restart by `processStartedAtMs` changing;
  a generation switch changes neither it nor the totals.
- Prometheus (labels `tenant`, `worker`, `class`):
  `of_host_do_rows_read_total` (SQL read + KV read estimate),
  `of_host_do_rows_written_total` (SQL written + KV write estimate +
  `setAlarm` rows), `of_host_do_requests_total{kind}` (`http`, `rpc`,
  `alarm`, `wsUpgrade`, `wsMessagesIn`), and
  `of_host_do_usage_probe_failures_total{kind}` (`poll`, `final`) for
  probes that failed while last-known totals were kept.

Limits: counts accrued after the last successful poll are lost when
a generation crashes or is SIGKILLed at its drain deadline;
`deleteAllCalls` has no known row count and is reported only on the
introspect view; no active-seconds (duration) counter exists yet --
the probe carries no per-class activity signal. The cell controller
does not consume `InstancesView.usage` yet.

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
