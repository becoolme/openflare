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
  signing key material) — never client input.
- `vrt-host` owns DO lifecycle: placement leases and snapshots
  (`[placement]`, `[doSnapshots]` in `vrt-host.toml`), WAL machinery
  (`vrt-host/src/do_wal.rs`), and admin endpoints `of do-snapshot` /
  `of do-migrate`.
- Storage state is external to the bundle: a worker can be restarted,
  rescheduled or redeployed without losing object data.
- Alarms are durable object metadata, not process state:
  `storage.setAlarm()` persists the armed time, so an alarm armed before
  a runtime restart is still delivered by the new process and
  `getAlarm()` keeps reporting it. Restarting `vrt-host` (which
  supervises workerd) in place does not drop a pending alarm;
  `conformance/cases/durable-objects/do-alarm-restart` proves this
  end-to-end.

## Backends

One storage mechanism: `localDisk` SQLite managed by `vrt-host`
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

## Known differences from Cloudflare

- Standalone `transferred_classes` is **rejected at deploy time**. Standalone
  derives a class's storage identity from `(tenant, worker, class)`, so
  a cross-worker transfer would silently point it at an empty directory;
  it fails closed with `VRT_CONFIG_UNSUPPORTED_FIELD` and an explanatory
  message (`vrt-local/src/project_cfg.rs`). Control-plane deploys also reject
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
- Cloudflare's WebSocket-hibernation eviction is not emulated: an open
  Durable Object WebSocket session holds the tenant's in-flight guard,
  keeping the tenant awake until it closes (see
  [`docs/ingress-websocket.md`](../ingress-websocket.md)).
- `script_name` may only name an already-deployed worker **of the same
  tenant**; anything else fails closed at pack time.
- `migrations` are evaluated at deploy into the version's class set;
  `renamed_classes` carries the storage identity (`uniqueKey`) over so
  data survives the rename, `deleted_classes` removes the declaration.

## Unsupported keys and error shape

- `durable_objects` may only contain `bindings`; any other key (e.g.
  `durable_objects.something`) → `VRT_CONFIG_UNSUPPORTED_FIELD`.
- Per binding: only `name`, `class_name`, `script_name` —
  `durable_objects.bindings[0].<key>` → `VRT_CONFIG_UNSUPPORTED_FIELD`.
- Per `[[migrations]]` entry: `tag`, `new_classes`,
  `new_sqlite_classes`, `renamed_classes` (`{from, to}`),
  `deleted_classes`. `transferred_classes` →
  `VRT_CONFIG_UNSUPPORTED_FIELD` with a reason string; any other key →
  `VRT_CONFIG_UNSUPPORTED_FIELD`. This deploy-time rejection applies in both
  standalone and control-plane modes even though control-plane transfer has a
  separate explicit command.

## Examples and tests

- `examples/standalone-do` — `durable_objects.bindings` + a SQLite
  `[[migrations]]` entry, storage + alarm over `localDisk`.
- `conformance/cases/durable-objects/do-alarm-restart` — arms a
  self re-arming alarm, restarts `vrt-host` in place through the
  conformance runner's `restart` step, and asserts that the next alarm
  fires in the new process while pre-restart storage is intact.
- `vrt-host/tests/do_wal.rs`, `vrt-host/tests/do_transfer.rs` — WAL and
  transfer-path tests.
- `vrt-host/tests/do_w1r4_workerd.rs` — real-workerd DO tests (skip
  without a binary).
- `vrt-host/tests/s2z_hibernate_workerd.rs` — scale-to-zero / hibernation
  tests (skip without a binary).
- `shared/vrt-project-config-vectors.json` — golden vectors covering
  `durable_objects` and `migrations` normalization.

## Changelog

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
  is delivered by the new `vrt-host`/workerd process and pre-restart
  object storage is still present. No behavior change.
