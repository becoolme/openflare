# Cell report: metrics and resource stats

The cell controller periodically collects runtime facts and pushes one report
to the control plane. The report is the source of the console's request/error,
latency, CPU, cold-start, D1, queue, Workflow and Durable Object views — the
control plane never fabricates a missing number.

## Cadence and configuration

`[report]` in `cell-controller.toml`:

```toml
[report]
enabled = true          # default: on when [[pods]] or [d1sql] exist
interval_secs = 30      # 5..=3600
timeout_secs = 10       # 1..=60, per HTTP call
```

Each tick:

1. Scrapes every assigned pod's loopback `GET /metrics` (the `of-host`
   Prometheus exposition).
2. Diffs counters against the previous scrape and sends **window deltas**.
   A newly seen series after the first sample contributes `0` (unknown
   baseline), never its lifetime value; a process restart sets `reset`.
   Pod/boot, D1, DO-usage and container baselines are persisted in the cell
   state directory (`report-state.json`, mode 0600, atomic write) so a
   controller-only restart continues from the pending report's candidate
   baselines or the last acknowledged counters instead of resending cumulative
   values as a new first sample. Without a cell state directory (no fence file
   parent and no `cron_state_dir`) the checkpoint is memory-only.
3. Queries `of-sql` `POST /internal/stats` (signed service auth) for the D1
   databases and queues declared by the signed desired.
4. Calls each pod's `POST /v1/introspect/instances` for the declared
   Workflow/DO class dirs and lists `<hex>.sqlite` instance files.
5. `POST /api/internal/clusters/<cell>/of/metrics` with one document.

A failed pod/data-plane/class scan only adds an entry to `resources.errors`;
the rest of the report is still pushed. A failed or ambiguous push keeps the
exact report body pending and replays it (same `sampledAtMs`) before any newer
collection, so counters accrued meanwhile are sent in the following report's
delta rather than merged into a second timestamp. The control plane stores
reports idempotently per `(cell, sampledAtMs)`, so a dropped acknowledgement or
duplicate delivery cannot double-count a window. The pending report and the
candidate baselines are written to `report-state.json` before the push; after
acceptance the checkpoint is rewritten without the pending report. A crash
between delivery and acknowledgement therefore replays the same report on the
next start and the control plane deduplicates it. The same checkpoint preserves
per-pod and boot baselines across a controller-only restart.

## Wire shape

`fixtures/of-wire/cell-report.json` is the canonical example (the control
plane validates it with `apps/plane/src/cellReport.ts`).

- `pods[]`: `workers[]` (requests/errors/bytes/inflight/duration histogram),
  `tenants[]` (CPU seconds, RSS, DO object/storage gauges), `launches`,
  `wakes`, `wakeSeconds`.
- `resources.d1[id]`: size/pages/tables/indexes from the data plane.
- `resources.queues[id]`: backlog/bytes/visible/in-flight/delayed/dead,
  plus optional `messageRetentionMs`: the effective per-queue retention the
  data plane applies. Absent means unknown (an older data plane during a
  rolling upgrade), never zero or a locally invented default.
- `resources.workflows[workerId][name]` and
  `resources.durableObjects[workerId][className]`: instance ids/bytes,
  count, storage bytes, truncation. Only 64-lowercase-hex `.sqlite` stems are
  instances; symlinks and legacy scratch files are neither counted nor listed.
  A durable-object class entry may carry `takeover`
  (`waiting-for-lease` | `restoring` | `serving` | `failed`): the owning
  tenant's failover state derived from the pod probe (`last_error`
  `do-placement-unavailable` = waiting for the old holder's lease to lapse).
  Absent when unknown.
- `resources.durableObjects[workerId][className].usage`: that class's DO usage
  for this window, already differenced against the previous report (never a
  process-lifetime value). Absent when the host does not meter the class.
  `rowsRead`/`rowsWritten` are exact SQL rows, and `rowsWritten` includes one
  row per `setAlarm()`; `kvRowsReadEstimated`/`kvRowsWrittenEstimated` are the
  wrapper's per-key estimates and stay separate; `deleteAllCalls` has no known
  row count. `requests` breaks HTTP, RPC, alarm, WebSocket upgrade and inbound
  WebSocket message counts down by kind. `activeSeconds` is the class's
  approximate billable active time (128 MB is billed while active) and
  `complete` is `false` when that estimate missed a busy span. A host restart
  re-baselines the counters; a counter that goes backwards contributes its new
  value once, never a negative or wrapped spike.
- `host`: one whole-machine sample (`cpuUsageRatio`, `cpuCount`,
  `memTotalBytes`, `memAvailableBytes`, `load1`, `disks[]`). `cpuCount` is the
  number of online logical CPUs of the machine (the `cpuN` lines of
  `/proc/stat`), not a container CPU limit. Every field is absent when it could
  not be read. A control plane that predates `cpuCount` answers 400 for the
  unknown key; the controller then drops the field and retries once, so the
  rest of the report is still accepted.

R2 bucket stats are **not** in the desired (the physical bucket id is
control-plane knowledge), so the control plane requests them on demand with a
read-only `R2_STATS` cell op; the cell returns a bounded list-scan aggregate.

## Collection bounds

- Pod `/metrics` body: 4 MiB; instance response: 4 MiB; report: 8 MiB.
- 1000 instances per class, 5000 instances total across classes (the API
  marks `truncated`); remaining classes are skipped with an error entry.
- 500 table names per D1 database, 5000 table names total (the exact
  `tableCount` is still reported).
- 500 D1 databases and 500 queues per stats request.
- R2 stats scans at most 20,000 objects / 100 pages and sets `truncated`.
- If a report still exceeds 8 MiB, the point-in-time resource lists are
  dropped (marked truncated); if it is still too large, `resources` is
  omitted so the metrics window is not lost.

## What is intentionally still null

- Per-worker CPU: the runtime reports CPU per tenant process; attributing it
  to a worker would be fake precision. Per-worker cold starts are measured by
  the meter batch (see [metering](metering.md)).
- Queue `delivered`: lives in the cell-controller's local registry and is not
  part of the pod scrape yet.
- Workflow instance state counters (running/waiting/completed): the engine has
  no status index; the instance files are listed instead.
- DO `activeInstances`: no liveness index.
