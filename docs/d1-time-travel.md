# D1 Time Travel

`of-sql time-travel` restores a database to a historical commit. It reuses the existing
`snapshot + of-seg + manifest` chain and adds a small commit timeline; it does not maintain
per-minute snapshots.

This is an **offline operator command**: stop `of-sql serve` for the database, run the restore,
then restart the writer. An online API, platform cell-op and UI are follow-ups.

## Prerequisites

- `[persistence]` is `fs` or `s3` (the same store as the writer).
- The writer is stopped. The command takes the same local `db.lock` as the engine and fails with
  `writer appears to be running` if it cannot acquire it.
- History retention is enabled:

```toml
[persistence]
backend = "s3"
timeTravelRetentionMs = 604800000   # 7 days; default 0 = disabled
# ... [persistence.s3] ...
```

- `checkpointEveryCommits` is non-zero for cheap restores (default 64). Without snapshots the
  restore replays the segment chain from the initial image, which is correct but slower and
  depends on older segments still being retained.

## Command

```bash
# Resolve a wall-clock target (unix milliseconds) to the newest indexed commit at or before it.
of-sql time-travel \
  --config /etc/openflare/of-sql.toml \
  --db 01j2m8x4q9z7v3k6w5n1p0r8ta \
  --at 1799999999000

# Restore a signed bookmark (undo path).
of-sql time-travel ... --db <id> --bookmark 0000000000000002-000000000000002a-0123456789abcdef

# Inspect without changing anything; --json is machine-readable.
of-sql time-travel ... --db <id> --at <ms> --dry-run --json
```

The config is the same shape as the follower, minus `[follower]`:

```toml
dbRoot = "/var/lib/of-sql/dbs"

bookmarkSecretFile = "/etc/openflare/secrets/bookmark"  # for --bookmark / returned bookmarks

[persistence]
backend = "fs"
timeTravelRetentionMs = 604800000

[persistence.fs]
root = "/var/lib/of-sql/persistence"
```

`--at` is unix milliseconds. The resolved commit is the newest commit whose timeline timestamp is
`<=` the target. It is never rounded forward.

## Semantics

- The restored image is published as a **new commit** on a new writer epoch:
  `newLsn = previousHead + 1`, with a fresh snapshot at `newLsn`. The manifest lsn never rolls back.
- The command prints `previousBookmark` and `newBookmark`. The previous head stays addressable as
  long as its snapshot/segments are inside the retention window (undo is a normal bookmark restore).
- `--dry-run` reports the resolved commit, baseline snapshot and segment count without claiming
  the lease or rewriting the local database.
- Restore is crash-safe:
  1. the historical image is rebuilt in `.restore.tmp` and integrity-checked;
  2. it is renamed over `db.sqlite`;
  3. the new snapshot is uploaded;
  4. its snapshot-metadata sidecar is written (required for a republish point, which has no
     segment object of its own);
  5. the manifest CAS publishes `newLsn`.
  A crash before the CAS leaves the local sidecar behind the manifest lsn, so the next writer
  restores the old head (the failed attempt is discarded); a crash after the CAS leaves the
  published state.

## Timeline and retention

The writer records `(lsn, epoch, committedAtMs)` entries and flushes a small JSON chunk at every
checkpoint and every 16 commits. Consequences:

- time resolution is commit-level, not minute-rounded;
- the last few commits before a crash may be absent from the timeline; a target in that tail
  resolves to the newest indexed commit at or before it (never a future state);
- `--bookmark` does not need the timeline; it restores the exact signed point.

`timeTravelRetentionMs > 0` makes GC keep every snapshot inside the window plus one baseline
snapshot before it, and the segments above that baseline. Older snapshots/metadata are deleted.
With `0`, GC keeps only the bounded two-snapshot window used for follower catch-up, so Time Travel
is effectively limited to that window.

Storage cost: one snapshot per `checkpointEveryCommits` commits inside the retention window. Size the
window and checkpoint interval together. A periodic timer also runs retention for idle databases, so
expired snapshots converge to this keep set without a further commit.

`retainedSnapshotMaxBytes` (per database, default 4 GiB, `0` disables it) caps the total bytes of
retained baseline snapshots, Time Travel window included. When the retained set exceeds the budget,
GC drops the oldest eligible baselines first (and their metadata sidecars), logs a warning, and
increments `of_sql_snapshot_budget_drops_total`; the current manifest baseline and the oldest
baseline anchoring the window are never dropped, so one baseline larger than the budget can exceed
it. The retained set is exposed as `of_sql_retained_snapshots` and
`of_sql_retained_snapshot_bytes` gauges labelled by `kind` and `database_id`.

## Limits

- **Offline only** (P0): no HTTP admin endpoint, no platform API, no UI, no scheduled restores.
- Single database per invocation; the operator must know the derived `databaseId`.
- `--at` accepts unix milliseconds only (no RFC3339 parser in the data-plane binary).
- No timeline entry is created for commits that were never flushed before a crash.
- The restore itself is a full image rebuild (snapshot download + segment replay); large databases
  take time and temporary disk.
- Offline command: no cross-cell orchestration -- stop/restart the writer yourself. The online endpoint (above) exists precisely because the writer is externally managed.
- Time Travel does not change D1 wire semantics; `dump()`, sessions and bookmarks are unchanged.

## Online restore (writer-internal endpoint)

The offline command requires the writer stopped, but nothing in the architecture owns writer
process lifecycles -- so the online path runs the same crash-safe restore library **inside the
writer process**:

```
POST /internal/dbs/{id}/time-travel      {"atMs": <unix-ms>} | {"bookmark": "..."} [, "dryRun": true]
GET  /internal/dbs/{id}/time-travel/{restoreId}
```

- `POST` with `dryRun: true` is synchronous and metadata-only: it resolves the target against
  the persisted manifest/timeline and returns the would-be outcome **without disturbing the
  serving engine** (the restore library skips the local flock for dry runs).
- A real `POST` gates the database in the engine registry, evicts the serving engine, flushes
  the timeline tail and releases the lease (`release_lease` -- so online resolution actually
  sees the latest commits, unlike a crashed-writer offline restore), drains in-flight Arcs
  with a bound, then runs the restore and returns `202` + `restoreId` immediately.
- While the restore runs, reads *and* writes for that database fail closed with a retryable
  error -- the database never serves pre-restore content under the new epoch, and no cold
  open can race the rebuild. Other databases on the same writer are unaffected.
- `GET` polls `running` / `done` / `failed` with the full outcome (including `previousBookmark`
  for undo). The restore is asynchronous because large databases rebuild the full image.
- On completion the gate clears and the next request cold-opens at the restored epoch/lsn
  through the standard claim path -- the same path a writer restart takes.
- Failure of any step (resolution, drain timeout, object store) still clears the gate; the
  database reopens at its pre-restore head because the restore publishes nothing until the
  final manifest CAS.

Limitations of the online path: one restore per database at a time (the registry gate is also
the mutex); restore status is in-memory (a writer restart mid-restore abandons the op -- the
database simply cold-opens, and a crashed restore never publishes); cross-cell failover pairs
are not coordinated (the writer process stays healthy, so automatic failover does not trigger,
but an operator running concurrent promotion and time travel can still race the manifest CAS
-- the CAS fails closed, never corrupts).

## Tests


`of-sql/tests/time_travel_tests.rs`:

- timeline flushes independently of checkpoints;
- restore by time, by signed bookmark, and re-restore of the produced bookmark;
- continuation after restore uses `newLsn + 1` and the new epoch;
- undo of a restore through `previousBookmark` reproduces the pre-restore head exactly
  (including undo-of-undo, checkpoint baselines, chains split across a takeover boundary,
  and the writer cold-open from a bare local root) -- the segments behind the pre-restore
  head survive the restore inside the retention window (issue #311);
- a target after a snapshot-only republish but before the next checkpoint still resolves
  through the republish snapshot sidecar after the manifest baseline advances; the sidecar
  write is part of the durable republish protocol, and a missing, malformed, key/lsn-tampered,
  or hash-tampered sidecar fails closed instead of restoring the wrong image (issue #315);
- dry run leaves the manifest and local image untouched;
- a live writer lock is refused;
- retention keeps the in-window snapshots plus one baseline and replays from the right segment.

`of-sql/tests/time_travel_cli.rs` runs the real binary against an fs store and asserts the JSON
output and the restored row count.

`of-sql/tests/time_travel_http_tests.rs` drives the online endpoints end to end: live-writer
dry run, gated restore with polling, cold-open at the restored image, resumed writes, bad-input
rejection, and failure of a no-manifest restore with the gate cleared.
