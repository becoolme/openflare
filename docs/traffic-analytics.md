# Traffic analytics (cell → control plane)

of-host counts every completed tenant response into per-minute,
per-hostname tables (requests, bytes, status classes, methods,
normalized paths, countries, salted visitor hashes). The cell-controller
collector drains those tables and pushes them to the control plane, which
serves the console's analytics views.

## Where it runs

- **of-host** exposes `POST /internal/traffic/collect` on the loopback
  control listener, mounted only when `OF_TRAFFIC_ANALYTICS_TOKEN` is set
  and non-empty. Requests must carry the same value in
  `x-of-traffic-token`. The endpoint is read-and-delete and only returns
  completed minutes. A pod keeps 8 minute slots; minutes that are not
  collected in time are dropped.
- **cell-controller** runs the collector (`cell-controller/src/traffic.rs`)
  when `[traffic_analytics]` is present, `OF_TRAFFIC_ANALYTICS_TOKEN` is
  set in its environment and `[[pods]]` lists loopback bases. A missing
  token or a non-loopback base logs an error and leaves the collector off;
  the rest of the controller keeps running.

```toml
[traffic_analytics]
tokenEnv = "OF_TRAFFIC_ANALYTICS_TOKEN" # default
intervalSecs = 30                       # default; minimum 5
timeoutMs = 10000                       # default; per pod request and per push
```

Both containers must read the token from the same secret.

## Delivery semantics

- Each tick drains every pod, then merges all pods' data for one
  hostname and minute into a single snapshot.
- The control plane stores a host-minute by replacing the bucket, so the
  collector always pushes the merged total, never a delta. Buckets are
  kept for 15 minutes; if a pod hands out a minute in a later tick, the
  collector re-pushes the larger snapshot.
- Before a dirty snapshot may be pushed, the collector writes the merged
  bucket to a SQLite state file in the cell state directory
  (`<state dir>/traffic/traffic-buckets.sqlite3`, inside a private 0700
  directory). The state dir is the fence file's parent, then
  `cron_state_dir`, then the controller working directory as the local-dev
  fallback. Clean buckets stay there for the merge horizon. A controller
  restart reloads them, so late pod data is added to the same total instead
  of replacing the stored minute with only that pod's partial counts. This
  guarantee requires one collector at a time and a state directory that
  itself survives the restart (normally the durable volume used for the
  revision fence). If that state cannot be opened or written, the collector
  stays off or skips the push rather than risking a partial overwrite. A
  crash after a pod drain but before the pre-push write can still lose the
  newly drained data; it cannot make an already stored count go down.
- A bucket stays pending until a push that contains it succeeds. Pending
  buckets are kept for up to 60 minutes while the control plane is
  unreachable, then dropped (`of_cell_traffic_push_total{outcome="dropped"}`).
- Windows are clamped to the control-plane schema before they leave the
  cell: invalid hostnames (IP literals, single labels, ports) are skipped,
  the runtime's `other` overflow path and invalid paths become `/*`, paths
  are capped at 2000, visitors at 4096 and countries at 250 per window
  (the window is then marked `approximate`).
- Per-minute tables in of-host are bounded: at most 4096 distinct
  hostnames are recorded per window (new hostnames past the cap are not
  recorded and the window is marked `approximate`; hostnames already
  recorded keep counting). Each admitted hostname always gets its host
  state and request/byte totals; those two series are bounded by the
  host cap alone and are not charged to any byte budget, so one tenant's
  detail traffic cannot stop another tenant's hostname from being
  counted. Status, method and country series draw from a separate
  per-window allowance (4 MiB by default); when it is exhausted the
  dimension is skipped for that request and the window is marked
  `approximate`. Paths and visitors draw from the per-host (768 KiB) and
  per-window (4 MiB) detail budgets, and paths per host are capped at
  2000 and visitors per host at 4096 (overflow folds paths into `other`
  or drops the visitor and marks the window `approximate`).
- Pushes are chunked at 2000 windows / about 6 MiB per request.

## Limitations

- **One collector per cell.** The pod endpoint is read-and-delete, so two
  live cell-controller replicas would still split the minute and overwrite
  each other upstream; restart persistence does not coordinate simultaneous
  writers. Run a single replica (the default) for cells with analytics
  enabled.
- **Unique visitors across pods are approximate.** Each of-host process
  salts visitor hashes with its own random key, so one visitor reaching
  two pods in the same minute is counted twice.

## Observability

- `of_cell_traffic_push_total{outcome}`: `pushed`, `push_failed`,
  `persist_failed`, `collect_failed`, `dropped`.
- `of_cell_traffic_windows_total{outcome}`: host-minute windows pushed or
  dropped.
- `of_cell_traffic_skipped_total`: windows skipped before merge (invalid
  hostname or older than the merge horizon).
