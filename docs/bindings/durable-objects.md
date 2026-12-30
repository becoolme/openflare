# Durable Objects

Durable Object namespaces and classes declared in wrangler form, with
SQLite storage on workerd's `localDisk` path inside the tenant workerd.

**Status: Partial**

## Wrangler configuration

From `examples/standalone-do/wrangler.toml`:

```toml
[durable_objects]
bindings = [{ name = "COUNTER", class_name = "Counter" }]

[[migrations]]
tag = "v1"
new_sqlite_classes = ["Counter"]
```

A binding in another worker of the same tenant is allowed via
`script_name` — the target worker must already be deployed (it is
resolved to a worker id at pack time, fail closed on a miss).

## Where it runs

- The namespace stub (`env.COUNTER.idFromName(...).get(...)`) is a native
  workerd `durableObjectNamespace` binding; the actor runs inside the
  declaring worker's isolate.
- Storage is `localDisk` SQLite under the host's `doStorageDir`:
  `<dir>/<tenant>/<workerId>/<uniqueKey>/`. `uniqueKey` is server-minted
  at deploy (HMAC over tenant + worker + class under the deployment
  signing key material) — never client input. That plain derivation is
  only a class name's first generation: after a rename or delete frees
  the name, a re-added class mints a fresh generation-salted key, so it
  can never collide with the rename target's directory or resurrect a
  deleted class's data. The signed desired document also rejects two
  classes of one worker sharing a `uniqueKey`.
- `of-host` owns DO lifecycle: placement leases and snapshots
  (`[placement]`, `[doSnapshots]` in `of-host.toml`), WAL machinery
  (`of-host/src/do_wal.rs`), and admin endpoints `of do-snapshot` /
  `of do-migrate`.
- Storage state is external to the bundle: a worker can be restarted,
  rescheduled or redeployed without losing object data.
- Alarms are durable object metadata, not process state:
  `storage.setAlarm()` persists the armed time, so an alarm armed before
  a runtime restart is still delivered by the new process and
  `getAlarm()` keeps reporting it. Restarting `of-host` (which
  supervises workerd) in place does not drop a pending alarm;
  `conformance/cases/durable-objects/do-alarm-restart` proves this
  end-to-end.

## Backends

One storage mechanism: `localDisk` SQLite managed by `of-host`
(`doStorageDir`, required whenever a tenant declares DO classes or
workflows — its absence fails the tenant render). `new_classes` (the
KV-backed class kind on Cloudflare) maps to the same SQLite store with
`enableSql = false`, i.e. the `state.storage.sql` surface is not
exposed; `new_sqlite_classes` sets `enableSql = true`.

## Control-plane deploy

`of deploy --profile ...` translates the same wrangler configuration against
the control plane with an explicitly smaller migration subset:

- `new_sqlite_classes` produces `{className, enableSql:true}` and
  `new_classes` produces `{className, enableSql:false}` additive declarations.
  The plane mints and owns each class `uniqueKey`; repeating a declaration is
  idempotent and never rotates storage identity.
- An existing plane class with the opposite `enableSql` mode fails closed.
  OpenFlare does not silently convert a namespace's backend.
- Same-worker bindings may reference classes declared by the config or already
  present on the plane worker. Cross-worker `script_name` bindings require the
  target worker to be active and to declare the class.
- `renamed_classes`, `deleted_classes`, and `transferred_classes` are rejected
  for control-plane deploy. Plane class rows are worker-scoped mutable
  lifecycle state rather than version-scoped desired state, so deploy must not
  implicitly replay destructive or transfer operations. Cross-worker transfer
  is available only as explicit lifecycle commands:
  `of durable-objects transfer --worker <destination> --from-script <source>
  --from <sourceClass> --to <destinationClass>`,
  `of durable-objects rename --worker <worker> --from <oldClass> --to <newClass>`, and
  `of durable-objects delete --worker <worker> --class <class>`.
  Transfer atomically moves the existing class row, preserving `uniqueKey` and
  `enableSql`, and fails closed when an active version still references the
  source class, the destination class exists, or the source already has
  transfer lineage. Rename carries the same `uniqueKey` forward. Delete uses
  the direct plane DELETE endpoint, so a missing class fails with 404. It fails
  with 409 while an active version still references the class; inactive
  historical versions do not block, but activating them afterwards fails closed.
  The plane's signed deletion tombstone authorizes the cell to destroy exactly
  the deleted storage key.
  Observability is cell-scoped by class name:
  `of durable-objects stats <class>` aggregates runtime-reported instance
  counts and storage bytes across the workers declaring the class, and
  `of durable-objects instances <class>` lists the engine-reported instances.
  Both read the cell's latest resource sample, which trails real time by one
  collection interval.
- Removing an additive migration from config does not delete the plane class
  row. This mirrors the storage-owning nature of migrations: deploy never
  garbage-collects unreferenced Durable Object state.

## Cold object export

SQLite-backed objects support a read-only cold export flow. The export does
not launch a writer, freeze the live writer, open the live class directory, or
change placement. The host reconstructs one object from the latest committed
class snapshot plus the object's adoptable uploaded WAL chain, verifies the
reconstructed database, and returns a ZIP artifact containing `main.sqlite`
(the complete reconstructed image), `INCOMPLETE.txt` when the chain stopped
before all uploaded committed data, and optionally `main.sqlite-wal` when a
future source leaves a SQLite journal sidecar. A class snapshot is required:
genesis-only WAL chains cannot prove completeness and are rejected rather
than becoming empty databases.

The cell relays that artifact through the existing digest-checked transfer
object channel and reports `incomplete`, `stop`, snapshot provenance, and
replay provenance in the operation result. The CLI verifies the artifact
digest before use, folds an optional SQLite WAL sidecar into the main file,
runs SQLite `integrity_check`, and atomically renames the result into the
requested output path. Incomplete output is explicitly marked; it is a
last-readable-committed-state artifact, not a claim of freshness.

Export freshness is bounded by what has reached cold storage. With WAL
replication disabled the artifact can be as old as the latest snapshot; with
replication enabled it also includes uploaded segments, but even
`incomplete: false` does not promise the newest acknowledged write because
the live writer may hold newer committed pages that have not uploaded yet.
`incomplete: true` means the contiguous uploaded chain stopped early (a gap,
corrupt object, missing anchor or replay cap), so the file is the last
readable committed prefix rather than a point-in-time promise.

The exported database is a debugging copy. It includes SQLite-internal
`_cf_*` / `_of_*` tables and excludes in-memory object state, open sockets,
alarms not yet written to storage, and every other object in the class.
Editing the file changes nothing in production; there is no import or
restore path from this artifact. Only SQLite-backed classes are supported;
KV-only classes are rejected before reconstruction starts.

## Redeploys and the switch hold

A worker with no Durable Object classes is redeployed blue/green: the new
generation becomes ready before traffic moves, so clients see no gap.

A tenant that declares Durable Object classes cannot run two generations over
the same SQLite files at once, so `of-host` performs a **serialized switch**:
the old generation drains, its placement leases and snapshots are handed over,
the class directories are checked and restored if needed, and the new
generation launches. Requests that arrive during that window are **held** at
ingress (and by the cron, queue and workflow dispatch entry points) and
released to the new generation once it is ready.

A held request that cannot be served returns `503` with
`x-of-error: worker_unavailable` and `Retry-After: 1`, and increments
`of_host_switch_hold_rejects_total{reason="timeout"|"capacity"}`. The
`worker_unavailable` platform log event (`of logs`) includes that reject
reason (`timeout` or `capacity`) in its message.

**What the hold covers.** The hold covers the whole serialized switch while
the request hold gate is open: the old generation's drain, the per-class
placement handoff/restore/claim pipeline, and the new generation's
launch/swap/reload until routes are installed. While a switch is in
progress, a held request waits for the switch to finish up to
`ingress.switchHoldMaxMs` measured from switch start, not only
`ingress.switchHoldMs`; this keeps a switch that finishes a stage late
from rejecting requests that arrived early in the window. A request that
arrives late in the window always gets at least its own `switchHoldMs`.

Cron triggers, queue deliveries and workflow operations are held for at most
`switchHoldMs` and are not extended to the ceiling. Their callers run under
fixed timeouts, and the retryable `503` they get instead leaves the event
undelivered, so it can be sent again after the switch.

**Host restarts (cold start).** When `of-host` itself restarts (an upgrade
or a crash), there is no old generation to serve from: a tenant's hostnames
are not routed until its first generation is ready, and before the first
route table is published no hostname is. Requests for those hostnames are
held at ingress for up to `ingress.coldStartHoldMs` (default 60 s) and
continue as soon as the route goes live. A hostname that turns out not to
be configured once the table is installed gets the usual `404`
`unknown_host`; a request still waiting when the budget runs out gets the
retryable `503` `host_starting` with `Retry-After: 1`. When the owning
tenant cannot plausibly serve before the request's deadline (an assembly
failure or a non-retryable launch failure is recorded, its next launch
retry is due after the deadline, or it is circuit open, draining or
stopped), the hold fails fast with that same `503` `host_starting` and
`Retry-After: 1` instead of waiting out the budget; a request already held
is woken whenever the tenant's launch state changes and re-checked. A
launch that is waiting out a DO lease or handoff (`do-placement-unavailable`
/ `do-transfer-handoff`, e.g. the previous process's lease still has a few
seconds of TTL after a host restart), or a crash whose retry is due before
the deadline, is still progressing: the request keeps holding and is
served once the retry launches. Held requests
are bounded per tenant by `switchHoldMaxReqs` and `switchHoldMaxBytes`;
requests that arrive before any table names their hostname share one extra
bucket with the same caps and wait at most 1/12 of the configured budget
(5 s at the 60 s default). Rejects increment
`of_host_cold_start_hold_rejects_total{reason="timeout"|"capacity"|"tenant_failing"}`.

**What the hold does not cover.** It does not hold requests when
`switchHoldMs = 0` (holding disabled: immediate `503` with reason
`timeout`) or after the gate closes on an abandoned/failed switch (held
requests are released into the typed not-ready `503` immediately). It does
not queue request bodies beyond the declared-byte cap below, does not
replay a request that was already in flight on the old generation (those
drain up to the cap below, then are force-killed with their generation),
and does not apply to blue/green non-DO redeploys. When the switch exceeds
`switchHoldMaxMs`, waiters time out with reason `timeout`; `switchHoldMaxMs`
is a ceiling on the wait, not a bound that aborts the switch.

The old generation's drain inside that window is bounded. On the switch path
its drain deadline is capped at
`ingress.switchHoldMs - supervisor.doSwitchWaitUntilGraceMs` (and at
`supervisor.drainTimeoutMs`): a generation still busy when the cap passes
is force-killed, leaving the new generation's launch inside the hold. Upgraded
(WebSocket) sessions never count toward that wait at all — the slot
force-closes them as soon as the switch begins, with WebSocket close code
`1001` ("going away"), so clients reconnect to the new generation instead
of pinning the old one until their session ends. Each force-closed socket
increments `of_host_ws_force_closed_total`. Ordinary in-flight requests
still drain normally up to the cap.

**Checking the local data.** When a class has a committed snapshot, its local
directory is checked against that snapshot before the new generation launches.
The full check reads the snapshot files and databases from end to end, so its
cost grows with the stored data. Each file whose size matches the snapshot is
compared by sha256. Each changed database gets `PRAGMA quick_check`, which
catches damage to the page structure, and then `PRAGMA integrity_check`, which
also looks up every row in every index.

During a launch or switch, the sha256 comparisons and `quick_check` of a user
Durable Object class share a 5-second scan budget per class. A class that runs
out of it is left out of the degraded generation with its local data untouched,
and `of_host_do_restore_scan_timeout_total` goes up. The background probe that
brings a left-out class back runs the same scan without this budget, so a large
class on a cold page cache comes back once its scan finishes. Classes that must
start for the tenant to launch at all (Workflow Engine classes) also scan to
the end, because leaving them out is not possible.

All databases of a class share 5 seconds of `integrity_check`. When that runs
out after `quick_check` finished, the local data is kept on the quick check
alone and `of_host_do_restore_integrity_unfinished_total` goes up (alert
`OpenflareDoRestoreIntegrityUnfinished`). Once the generation installs, a
background task re-runs the full `integrity_check` without the 5 s limit and
records its verdict in `of_host_do_restore_integrity_recheck_total{outcome}`;
a damaged result logs the class and database and alerts as
`OpenflareDoRestoreIntegrityDamaged`. The time a class spends
in this check or in a restore does not count against the launch's total budget,
so one large class cannot make the whole tenant fail to start. `of-host` skips that scan only when the
previous generation was the last writer of the directory, stopped on request
with exit status 0 (not force-killed), and left no unfinished replay. A
same-process switch proves that with its carried lease. A graceful host stop
instead leaves a one-shot `<uniqueKey>.clean-exit` proof beside the class; the
next launch may use it only when the fresh placement epoch is the proof
lease epoch's successor and the proof's writer epoch, the record's
`writer_epoch`, and the directory's lease-epoch stamp all agree. The launch
consumes the proof before restore, replay, or workerd can mutate the
directory. Each database listed in the snapshot then gets a quick check:
the file exists, its header is valid, and its length covers every page the
header counts. A database that fails the
quick check sends the directory through the full check. The full check also
still runs after a crash or forced kill, when proof is missing, mismatched,
or already consumed, after a takeover by another host, and when a launch is
retried. `of_host_do_restore_scan_skipped_total` counts the skipped scans.
Damage inside a page, with an intact header and length, is not noticed by the
quick check.

Each serialized switch closes with one structured host log line,
`"serialized DO switch summary"`, reporting `total_ms` (gate open to
install/abandon), per-stage `drain_ms`, `waituntil_ms`,
`sigterm_to_exit_ms`, `placement_ms`, `swap_ms`, `exit_to_ready_ms`, and
the window's `held_requests`, `rejected_timeout` and `rejected_capacity`
counts. The per-stage histograms
`of_host_do_switch_stage_seconds{stage=...}` and
`of_host_do_switch_wait_seconds` remain available for alerting.

The hold is configured in the `[ingress]` section of `of-host.toml`:

```toml
[ingress]
switchHoldMs = 10000          # drain budget / old-generation switch-hold budget
switchHoldMaxMs = 60000       # ceiling on the extended wait, from switch start
coldStartHoldMs = 60000       # wait for a hostname whose tenant is still launching
switchHoldMaxReqs = 256       # per-tenant cap on simultaneously held requests
switchHoldMaxBytes = 33554432 # per-tenant cap on held request bodies (declared bytes)

[supervisor]
doSwitchWaitUntilGraceMs = 2000 # waitUntil drain on the switch path; must be < switchHoldMs
doStandbySwitch = false         # activate a waiting process instead of reloading it
```

| Key | Default | Range | Meaning |
| --- | --- | --- | --- |
| `ingress.switchHoldMs` | `10000` | `0`-`300000` | Base serialized-switch budget. Caps the old generation's drain at `switchHoldMs - doSwitchWaitUntilGraceMs`. `0` disables holding: every request that arrives mid-switch gets an immediate `503` (`reason="timeout"`). |
| `ingress.switchHoldMaxMs` | `60000`, or `switchHoldMs` if that is larger | `1`-`600000` | Ceiling on the extended wait of requests held while the switch gate is open, measured from switch start. Must be >= `switchHoldMs` when both are set and holding is on. |
| `ingress.coldStartHoldMs` | `60000` | `0`-`300000` | Longest wait for a hostname while the host is starting (no route table yet, or the tenant's first generation not ready). `0` disables it: an immediate `503` `host_starting`. Failing tenant launches fail fast instead of waiting; unattributed requests (before the first route table) wait at most 1/12 of this budget. |
| `ingress.switchHoldMaxReqs` | `256` | `1`-`1000000` | Held requests per tenant. Beyond it, new arrivals get an immediate `503` (`reason="capacity"`). |
| `ingress.switchHoldMaxBytes` | `33554432` (32 MiB) | `1`-`17179869184` | Sum of the declared body sizes (`Content-Length`) of held requests per tenant. Beyond it, an immediate `503` (`reason="capacity"`). |
| `supervisor.doSwitchWaitUntilGraceMs` | `2000` | `0`-`30000` | How long a draining old generation may keep running pending `ctx.waitUntil` work on the switch path. Must be strictly less than `switchHoldMs` (when holding is on), or the host refuses to start. |

| `supervisor.doStandbySwitch` | `false` | `true`/`false` | Start the new generation with `workerd serve --do-standby`: it runs its final config but opens no Durable Object storage. Once the old process has exited and the storage leases are held, the host activates it over the control channel, and it opens the storage and schedules the stored alarms without a reload. Needs a workerd with that flag; the host logs a warning and keeps the reload otherwise. |

The same request and byte caps also bound requests held while a hibernated
tenant wakes.

Sizing guidance:

- `switchHoldMs` controls the old generation's drain cap. Keep
  `switchHoldMaxMs` larger than the realistic whole switch (drain, placement
  pipeline, swap/reload and readiness); a switch is typically a few seconds
  and the default gives 60 s of headroom. Raise `switchHoldMaxMs` if
  `reason="timeout"` rejects appear during deploys and clients tolerate the
  extra latency. Keep it below your upstream proxy and client timeouts, or
  the client gives up before the host answers.
- The 60 s defaults of `switchHoldMaxMs` and `coldStartHoldMs` match the
  bundled cell-router's upgrade hold (`EDGE_UPSTREAM_HOLD_MS`, 60 s), which
  covers the moment `of-host` is not listening at all, and stay well below
  the roughly 100 s origin timeout of a proxying CDN. `switchHoldMs` stays
  at 10 s: it also caps the old generation's drain and is the whole wait
  for cron, queue and workflow events, whose callers have fixed timeouts.
- In-flight requests on the old generation drain for up to
  `supervisor.drainTimeoutMs` (default `30000`) on ordinary drains.
  On the serialized-switch path the wait is capped at
  `switchHoldMs - doSwitchWaitUntilGraceMs` instead, so deploys
  cannot stretch the drain into a `503` storm: a request
  still running at the cap is force-killed with its generation.
  Upgraded (WebSocket) sessions are excluded from the wait
  entirely — they are closed with `1001` at switch start (see
  above).
- Raise `switchHoldMaxReqs` / `switchHoldMaxBytes` if `reason="capacity"`
  rejects appear under deploy-time bursts. Held requests stay in host memory,
  so the byte cap is the memory bound.
- Set `switchHoldMs = 0` only if clients retry `503` themselves and you prefer
  fast failure over latency.

## Degraded class launches

When a user Durable Object class fails placement, handoff, restore or its
local integrity check at launch, `of-host` can leave just that class out and
launch the rest of the tenant (Workflow Engine classes always fail closed).
The left-out class is omitted from its worker's `durableObjectNamespaces`, so
workerd never opens its storage directory, and every binding that targets it
becomes a stand-in namespace over the internal `openflare:do-unavailable`
module.

The stand-in keeps the namespace id API usable and derives ids exactly like
the real namespace: `idFromName(name)` is deterministic, `newUniqueId()`
returns a valid id for the same namespace key, and `idFromString()` and
`equals()` round-trip. An id persisted while the class is degraded therefore
still names the same object after recovery. Every call on a stub rejects with
a retryable error carrying `code = "do_class_unavailable"` and
`retryable = true`.

If that error escapes a worker's `fetch` handler without being caught, the
runtime returns `503` with `Retry-After: 1`, `content-type: application/json`,
and body `{"error":{"code":"do_class_unavailable","message":"..."}}`. This
mapping covers object default exports, `WorkerEntrypoint` classes and
service-worker `fetch` listeners; tenant code that catches the error can still
choose its own response. Errors raised outside a worker fetch handler (alarms,
`scheduled` or `queue` handlers, RPC methods, or `waitUntil` work) are not
converted into an HTTP response.

While the degraded generation serves, a background probe retries the left-out
classes with exponential backoff (1 minute up to 30 minutes), and a passing
probe switches back to the full generation. If that full generation fails to
spawn or become ready, `of-host` restores the last good degraded class set:
if the old degraded generation never drained it keeps serving, otherwise the
degraded spec is retried for up to three immediate attempts before the normal
crash backoff takes over. A
passing probe that fails to switch back escalates the next probe backoff; the
backoff resets only after a full generation serves without left-out classes
for 5 minutes. See `docs/runtime-alerts.md` for the `DoClassDegraded` alert.

## Pre-deploy snapshots and rollback

Before a deploy that changes the version of a worker with Durable Object
classes opens the serialized switch, `of-host` snapshots each class the new
version keeps while the old generation is still serving. The snapshot runs
outside the switch hold, so held requests do not wait longer for it. A restart
with an unchanged worker version takes no pre-deploy snapshot.

- **Damage check.** The snapshot passes the same pre-commit database check as
  periodic snapshots (quick check + integrity check) before it is committed.
- **Pins and retention.** Pre-deploy snapshots are pinned on the class's
  placement record so normal post-commit cleanup keeps them, and are recorded
  with the version that was being replaced. Pins survive host restarts and
  lease changes. Defaults: the last 3 deploys per class, each for 24 hours.
  Bounded pins, expired pins, and the usual two-snapshot rotation are cleaned
  up by later commits; a class purge removes the whole class prefix, pins
  included.
- **Rapid and unchanged deploys.** If a verified snapshot of the class was
  committed within the reuse window (default 60 seconds), that snapshot is
  pinned again instead of copying the class a second time. Outside the window,
  the newest pin can still be reused when the source-file hashes recorded with
  it prove that the complete class directory, including SQLite WAL/journal
  sidecars, has not changed since that pin. Any write, missing fingerprint or
  unreadable file falls back to a fresh copy.
- **Unused classes.** A class that has never stored data has nothing to copy.
  It counts as `outcome="empty"` and does not stop a strict deploy.
- **Time limit, free space and strict mode.** The step has a time limit
  (default 60 seconds). A fresh copy starts only while the snapshot staging
  volume has at least `preDeployFreeFloorBytes` free (default 2 GiB; `0`
  disables the floor); reuse is attempted first because it does not need a
  local copy. By default, a failure, timeout or low-disk skip logs a warning,
  bumps `of_host_do_pre_deploy_snapshots_total` with outcome `failed`,
  `timeout` or `skipped_low_disk`, and continues the deploy. With
  `preDeployStrict = true` the deploy is stopped and the old generation keeps
  serving (with the usual bounded retry). `of_host_do_pre_deploy_snapshot_seconds`
  measures the added deploy time per class.
- **Cost and observability.** Each fresh pre-deploy snapshot is a full copy
  of the class's SQLite files in the object store while its pin is active, in
  addition to the two newest snapshots. Reusing an unchanged pin avoids the
  extra copy, so back-to-back deploys of a class whose data does not change do
  not multiply storage. With the defaults, up to 3 extra copies per class for
  24 hours remain possible when the data does change; size disk scratch space
  and object storage for that. Unchanged detection adds read-only source-file
  hashing inside the same deploy time limit. The staging copy on local disk is
  removed after every attempt, and any crash orphan under `do-snap-tmp` is
  swept at host startup. `of_host_do_snapshot_class_bytes` reports the latest
  committed baseline bytes per class, `of_host_do_pre_deploy_pin_bytes` the
  retained pin bytes per class, and `of_host_do_snapshot_staging_bytes` the
  bytes currently present in the staging root.
- **Limits.** The old generation keeps writing between the snapshot and the
  switch, so those writes are in the live database but not in the pre-deploy
  snapshot. Restoring a pre-deploy snapshot also discards every write made
  after the deploy. Rolling a worker back to an older version does not restore
  data automatically; use the explicit restore operation below.

### Restoring a pre-deploy snapshot

The host exposes two authenticated operations on the loopback control listener
(same trust model as `/v1/do/migrate`: the caller sends the host's control
bearer token, read from `control-token` beside the desired envelope):

`POST /v1/do/pre-deploy-snapshots` lists a class's active pinned pre-deploy
snapshots:

```json
{
  "tenantId": "team",
  "workerId": "team:worker",
  "uniqueKey": "<64-hex class uniqueKey>"
}
```

Each returned snapshot includes `epoch`, `seq`, `manifest`, `files`, `bytes`,
`snapshotAtMs`, `pinnedAtMs`, `expiresAtMs`, `replacedVersion`, `version`, and
`writesLostMs` (how much write time would be lost right now).

`POST /v1/do/pre-deploy-restore` restores one chosen snapshot:

```json
{
  "tenantId": "team",
  "workerId": "team:worker",
  "uniqueKey": "<64-hex class uniqueKey>",
  "epoch": 1,
  "seq": 1234567890,
  "confirm": true
}
```

Without `confirm: true` the call returns `400` with `confirmationRequired` and
the `writesLostMs` estimate instead of changing anything. With confirmation it
fences the class's placement lease, stops the writer (the whole tenant process
stops, as with migrate freeze), replaces the class directory with the chosen
snapshot under the fence, and keeps the replaced directory as a rotated
`.replaced-bak.<epoch>-<ms>` backup generation (same backup rotation as other
restores). The restored directory contains only the snapshot files; the old
directory's `-wal`/`-shm` sidecars stay in the backup and the restored baseline
is detached from the replaced data's uploaded WAL chain, so that chain is never
replayed into the restored state. The restore then releases the fence and
re-acquires the next placement epoch so the class can relaunch from the
restored files. The response reports `writesLostMs`, `fencedEpoch`,
`resumedEpoch`, `backupKept`, and the restored manifest.

### Control-plane relay through cell-controller

The loopback host operations above are not reachable from the control plane,
so the cell relays them through the generic cell-ops channel — the same
control-plane-authenticated pull/ack channel as workflow, cron and
pod-exclusion ops. Two op kinds exist:

- `DO_PRE_DEPLOY_SNAPSHOT_LIST` with payload `{"uniqueKey": "<64-hex>"}` —
  the `DONE` result carries `snapshots` in the same shape the host returns
  (including `writesLostMsAtMs`, the host clock the estimate was measured at).
- `DO_PRE_DEPLOY_RESTORE` with payload
  `{"uniqueKey": "<64-hex>", "epoch": 1, "seq": 1234567890, "confirm": true}` —
  `confirm` defaults to `false`. An unconfirmed op changes nothing: the `DONE`
  result carries `confirmationRequired: true` and the `writesLostMs` estimate,
  so the caller can re-issue the same op with `confirm: true` once the
  estimate is accepted. A confirmed op's `DONE` result carries the restored
  manifest, `writesLostMs`, `fencedEpoch`, `resumedEpoch` and `backupKept`.

The cell resolves the tenant and the pod itself: the op's `workerId` and
`uniqueKey` must match a class declaration of the cell's installed signed
`compute.desired` (a class whose placement moved is served through its new
worker declaration), the tenant id comes from that document — never from op
payload — and the pod is the same exclusion-aware rendezvous assignment used
for workflow/cron delivery. `resourceKey` carries the unique key so ops for
one class keep their ordering group. The host then applies the same placement
lease fencing as a direct call. A confirmed restore is journaled before its
ack and never re-driven: once the request may have reached the host, a relay
transport failure is a terminal `FAILED` even when the host outcome is
unknowable, because re-restoring the same snapshot could discard writes made
after a first restore the ack never reported. The two provably-unconsumed
cases keep the op `PENDING` for retry instead: typed pre-fence host answers
(placement held or reserved elsewhere, pod still converging) and
connect-phase failures (the host never received the request, for example
while the pod restarts).

Cells report the `doPreDeployRestore` capability bit in the desired ACK when
the relay is wired (valid `[[pods]]` loopback bases, so the relay executor
initialised; a missing or invalid pod map leaves the bit off); the control plane only
dispatches these kinds onto cells that claim it. The confirmed-restore relay
timeout is 90 seconds, which covers the host drive bounded by the placement
stage timeout of default configurations (30s lease + 2×5s margin = 40s) with
headroom; hosts configured with a much larger placement lease can outrun it,
in which case the op fails terminally while the host-side restore still
completes or rolls back on its own.

Settings live in `[doSnapshots]` of `of-host.toml`:

| Key | Default | Range | Meaning |
| --- | --- | --- | --- |
| `preDeployTimeoutMs` | `60000` | `1`-`600000` | Time limit for the pre-deploy snapshot step in ms. |
| `preDeployStrict` | `false` | boolean | Stop the deploy and keep the old generation serving on failure/timeout/low-disk skip instead of continuing. |
| `preDeployKeep` | `3` | `1`-`32` | Number of pre-deploy deploys pinned per class. |
| `preDeployRetentionMs` | `86400000` (24h) | `1000`-`2592000000` | Pin lifetime per pre-deploy snapshot. |
| `preDeployReuseMs` | `60000` | `0`-`3600000` | Reuse a committed snapshot younger than this instead of copying; older pins are reused only when source hashes prove the class unchanged; `0` disables reuse. |
| `preDeployFreeFloorBytes` | `2147483648` (2 GiB) | `0`-`1099511627776` | Free bytes required on the snapshot staging volume before a fresh pre-deploy copy; `0` disables the floor. |

The pre-deploy snapshots are per class, and the step's timeout covers the
whole step across the classes of one deploy; classes not reached are reported
as timed out. CLI and console support for listing and restoring are out of
scope for this host change.

## Snapshot, WAL and writer lineage

Normally only the two newest snapshots of a class are kept (plus active
pre-deploy pins, see above), so the host checks each copy before it commits
it. A damaged database is never committed: the earlier
snapshots stay, the host logs `do snapshot NOT committed: the local database
is damaged` and counts `of_host_do_snapshot_damaged_total`. The class keeps
serving, but its backup stops advancing until the database is repaired or
restored, so alert on this counter. A class that is moving to another host
stays on its source host.

The check is `PRAGMA quick_check` plus `PRAGMA integrity_check`. The quick
check always runs to the end; it takes under a second for a 1 GB database. The
full check is limited to 60 seconds per snapshot, or 5 seconds for the final
snapshot of a class that is leaving the host, because the class is down then.
If the full check runs out of time, the snapshot is committed after the quick
check alone, `of_host_do_snapshot_check_unfinished_total` goes up, and alert
`OpenflareDoSnapshotIntegrityUnfinished` fires. Such a snapshot can still hold
an index that disagrees with its table, which a restore rejects or re-checks in
the background as above. Periodic checks read a private copy and do not block
the class.

The durable boundary for a class in the object store is the last
**committed snapshot**, plus — when `[doWal]` replication is enabled — the
WAL chain that snapshot's own writer epoch anchored to it. WAL replay is
adoptable only on a baseline committed by the last writer itself
(snapshot epoch == `writer_epoch`, invariant I1 in
`of-host/src/do_wal.rs`); a `Final` image adopts no chain because the
writer had already exited and the image is complete.

That makes an intermediate writer epoch that never commits a snapshot a
hard durability boundary. Example (epochs X then Y): X commits a
snapshot and writes further commits; Y takes over, claims
`writer_epoch`, writes and acknowledges commits, but exits without
committing a snapshot of its own.

- On a takeover that restores onto a fresh or other disk, only X's
  snapshot is served. I1 vetoes replay (snapshot epoch X != writer
  epoch Y), so Y's commits are dropped — and X's own post-snapshot WAL
  tail is not consulted either; the chain is keyed by the last writer.
  Y's commits were never part of a committed baseline or an anchored,
  adoptable chain, so they are inside the same snapshot RPO as any
  commit that reached only the writer's local disk.
- Y's commits do survive when the next launch runs on Y's own disk: the
  local dir is stamped with Y's epoch (`<uniqueKey>.lease-epoch`),
  equal to `writer_epoch`, so a healthy dir that is newer than the
  snapshot is kept as usual (same-host restart or redeploy).
- If instead an older holder returns (X again) with a local dir stamped
  before Y (`local_epoch < writer_epoch`) whose bytes diverge healthily
  from the X snapshot (classified `Newer` or `Live`), the switch
  **fails closed**: it neither serves that pre-Y copy (which would
  silently roll the class back past Y's acknowledged commits) nor
  replaces it with the snapshot (which would destroy X's
  post-snapshot commits and still lose Y's). The dir is left untouched,
  no writer is claimed, and the retry keeps failing until an operator
  resolves the provenance — for example by recovering the last
  writer's disk or snapshot into the store, or by deliberately
  retiring the divergent dir. A returning dir that is byte-identical
  to the snapshot (`Intact`), damaged (`Corrupt`, kept as a
  `.replaced-bak` generation), or absent still restores from the
  snapshot under the rule above.

In short: a writer epoch buys durability beyond its own disk only by
committing a snapshot (which anchors its WAL chain). Until then its
commits live on that disk alone.

## Known differences from Cloudflare

- Redeploying a tenant with Durable Object classes is not instantaneous:
  requests are held for the duration of a serialized switch (see
  [Redeploys and the switch hold](#redeploys-and-the-switch-hold)).
- Standalone `transferred_classes` is **rejected at deploy time**. Standalone
  derives a class's storage identity from `(tenant, worker, class)`, so
  a cross-worker transfer would silently point it at an empty directory;
  it fails closed with `OF_CONFIG_UNSUPPORTED_FIELD` and an explanatory
  message (`of-local/src/project_cfg.rs`). Control-plane deploys also reject
  the config field, but the explicit `of durable-objects transfer` lifecycle
  command can move a plane-owned class while preserving its storage lineage.
- `new_classes` objects run on the same SQLite store as
  `new_sqlite_classes`; they just lack `state.storage.sql`. On
  Cloudflare they use a distinct KV-backed store.
- **DO hibernation is gated.** A DO tenant may sleep only when the cell
  controller pushes a fresh safe alarm gate (`POST /v1/do-alarm/gate`) backed by
  the persistent alarm index. Due alarms wake the tenant through
  `/v1/do-alarm/wake`; workerd delivers the persisted `_cf_ALARM` on startup.
  Without a gate (older controller, failed scan, unknown class) the tenant
  stays resident. Workflow-declaring tenants still never hibernate.
- WebSocket hibernation through `ctx.acceptWebSocket()` works natively:
  workerd evicts the idle object and keeps its sockets
  (`of-host/tests/do_native_ws_hibernation.rs`). The tenant's workerd
  process itself does not sleep: an open session holds the in-flight
  guard until it closes (see
  [`docs/ingress-websocket.md`](../ingress-websocket.md)). The one
  exception is a redeploy: on the serialized switch the session is
  force-closed with `1001` "going away" rather than holding the
  switch open, and the client reconnects to the new generation.
- `script_name` may only name an already-deployed worker **of the same
  tenant**; anything else fails closed at pack time.
- `migrations` are evaluated at deploy into the version's class set;
  `renamed_classes` carries the storage identity (`uniqueKey`) over so
  data survives the rename, `deleted_classes` removes the declaration
  and publishes a signed deletion tombstone for the retired key, so
  the host purges that storage directory instead of retaining it
  forever. Re-adding the same class name afterwards mints a fresh
  `uniqueKey` (see above); a rollback to a version that still declares
  the tombstoned key suppresses the tombstone while the class is live
  again.
- Standalone worker deletion (`of delete --root <dir> --worker <name>`
  or `DELETE /v1/workers/{worker}` on the management API) removes the
  worker and tombstones every class key any of its versions ever
  served, so the host purges those directories. Renaming a standalone
  worker (deploying under a new name) mints a new worker id and fresh
  keys and does not carry data over; delete the old name to reclaim
  its storage.

## Unsupported keys and error shape

- `durable_objects` may only contain `bindings`; any other key (e.g.
  `durable_objects.something`) → `OF_CONFIG_UNSUPPORTED_FIELD`.
- Per binding: only `name`, `class_name`, `script_name` —
  `durable_objects.bindings[0].<key>` → `OF_CONFIG_UNSUPPORTED_FIELD`.
- Per `[[migrations]]` entry: `tag`, `new_classes`,
  `new_sqlite_classes`, `renamed_classes` (`{from, to}`),
  `deleted_classes`. `transferred_classes` →
  `OF_CONFIG_UNSUPPORTED_FIELD` with a reason string; any other key →
  `OF_CONFIG_UNSUPPORTED_FIELD`. This deploy-time rejection applies in both
  standalone and control-plane modes even though control-plane transfer has a
  separate explicit command.

## Examples and tests

- `examples/standalone-do` — `durable_objects.bindings` + a SQLite
  `[[migrations]]` entry, storage + alarm over `localDisk`.
- `conformance/cases/durable-objects/do-alarm-restart` — arms a
  self re-arming alarm, restarts `of-host` in place through the
  conformance runner's `restart` step, and asserts that the next alarm
  fires in the new process while pre-restart storage is intact.
- `of-host/tests/do_wal.rs`, `of-host/tests/do_transfer.rs` — WAL and
  transfer-path tests.
- `of-host/tests/do_w1r4_workerd.rs` — real-workerd DO tests (skip
  without a binary).
- `of-host/tests/s2z_hibernate_workerd.rs` — scale-to-zero / hibernation
  tests (skip without a binary).
- `shared/of-project-config-vectors.json` — golden vectors covering
  `durable_objects` and `migrations` normalization.

## Changelog

- 2026-12-25: Durable Object snapshot staging under `do-snap-tmp` is swept at
  host startup and removed after every snapshot attempt. Unchanged pre-deploy
  pins can be reused beyond the rapid-deploy window when source-file hashes
  match, fresh pins start only above the new `preDeployFreeFloorBytes` floor
  (default 2 GiB), and per-class snapshot/pin
  plus staging bytes are exported as metrics.
- 2026-12-23: The cold-start hold now fails fast with the retryable `503`
  `host_starting` (and `Retry-After: 1`) when the owning tenant cannot
  plausibly serve before the request's deadline (assembly or non-retryable
  launch failure recorded, next retry due after the deadline, circuit open,
  draining or stopped), including waking requests already held when that
  happens. DO lease/handoff waits (`do-placement-unavailable`,
  `do-transfer-handoff`) and crashes with a retry due before the deadline
  keep holding. Requests before the first route table still share the
  unattributed bucket, but now wait at most 1/12 of
  `ingress.coldStartHoldMs`. New reject reason `tenant_failing` on
  `of_host_cold_start_hold_rejects_total`.
- 2026-12-23: Requests for a hostname whose tenant is still launching after
  a host restart are now held at ingress (new `ingress.coldStartHoldMs`,
  default 60000; `0` restores the immediate `503` `host_starting`) instead of
  failing at once. The `ingress.switchHoldMaxMs` default rises from 30000 to
  60000. New metrics `of_host_cold_start_held_requests_total`,
  `of_host_cold_start_hold_rejects_total` and
  `of_host_cold_start_held_inflight`.
- 2026-12-20: Added the cell-controller relay for pre-deploy snapshot
  list/restore (`DO_PRE_DEPLOY_SNAPSHOT_LIST`/`DO_PRE_DEPLOY_RESTORE`
  cell-op kinds, desired-resolved identity, exclusion-aware rendezvous pod
  pick, journaled at-most-once confirmed restore) and the
  `doPreDeployRestore` desired-ACK capability bit. Control-plane API/CLI
  dispatch is tracked separately; no behavior change for cells without
  `[[pods]]`.
- 2026-12-20: Added pre-deploy Durable Object snapshots pinned for rollback
  (last 3 deploys, 24 hours each, rapid-deploy reuse window, time limit,
  optional strict mode) and authenticated host admin list/restore operations
  with explicit write-loss confirmation, fenced stop, backup generation and
  WAL-chain detachment. New config: `[doSnapshots] preDeployTimeoutMs`,
  `preDeployStrict`, `preDeployKeep`, `preDeployRetentionMs`,
  `preDeployReuseMs`. No behavior change for deploys without DO classes or
  unchanged-version restarts.
- 2026-12-19: A held request now waits for the whole serialized DO switch
  (up to the new `ingress.switchHoldMaxMs`, default 30000) instead of
  timing out at `switchHoldMs` while placement or swap stages finish; each
  switch logs one structured summary with total gap, per-stage times and
  held/rejected counts, and the `worker_unavailable` platform event names
  the reject reason. Behavior change on DO redeploys only.
- 2026-12-11: Pinned writer lineage X->Y->X where Y never commits a
  snapshot: a fresh-disk takeover serves only X's snapshot (I1 vetoes
  WAL replay when snapshot epoch != `writer_epoch`, dropping Y's
  commits as snapshot RPO), and a returning older-stamped holder whose
  local dir diverges healthily from the snapshot now fails closed
  instead of silently serving the pre-Y copy. Behaviour change on
  that returning-holder path only; the same-disk case (local stamp ==
  `writer_epoch`) is unchanged.
- 2026-12-10: Added standalone worker deletion (`of delete --root` /
  management `DELETE /v1/workers/{worker}`): the worker stops being
  served and every DO key it ever served is tombstoned for host-side
  purge, closing the orphaned-directory gap after a worker rename.
  New feature; no existing behavior changes.
- 2026-12-10: Serialized-switch drains are now bounded by the hold
  budget (`switchHoldMs - doSwitchWaitUntilGraceMs`) and upgraded
  (WebSocket) sessions are force-closed with `1001` "going away"
  (`of_host_ws_force_closed_total`) instead of stretching the switch
  toward `drainTimeoutMs` and 503ing held requests. Behavior change
  on DO redeploys only; ordinary drains are unchanged.
- 2026-12-10: Fixed standalone DO storage identity reuse after
  rename-then-re-add and delete-then-re-add (fresh generation keys),
  duplicate-`uniqueKey` rejection in desired validation, and missing
  deletion tombstones for `deleted_classes`. Behavior change; existing
  first-generation class keys are unchanged.
- 2026-12-10: Documented the serialized redeploy switch for DO tenants and
  how to configure the request hold (`ingress.switchHoldMs`,
  `switchHoldMaxReqs`, `switchHoldMaxBytes`,
  `supervisor.doSwitchWaitUntilGraceMs`). No behavior change.
- 2026-12-01: Documented explicit control-plane `of durable-objects rename` and
  `delete` lifecycle commands and their signed-tombstone storage semantics.
- 2026-12-01: Documented explicit control-plane `of durable-objects transfer`
  lifecycle semantics: the plane moves the existing class row and preserves
  storage lineage, while deploy continues to reject `transferred_classes`.
- 2026-11-30: Documented control-plane additive deploy support: bindings plus
  `new_classes`/`new_sqlite_classes` are translated through plane-owned class
  rows; rename/delete/transfer migrations fail explicitly rather than being
  silently dropped or replayed.
- 2026-11-20: Alarm persistence across a runtime process restart is now
  covered by the conformance suite (`do-alarm-restart`): a pending alarm
  is delivered by the new `of-host`/workerd process and pre-restart
  object storage is still present. No behavior change.
