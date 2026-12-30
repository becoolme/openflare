# Workflows

Cloudflare Workflows (`WorkflowEntrypoint` classes) running on a vendored
Cloudflare engine — a Durable Object inside the tenant's own workerd.

**Status: Partial**

## Wrangler configuration

From `examples/standalone-workflow/wrangler.toml`:

```toml
[[workflows]]
name = "order-flow"
binding = "WF"
class_name = "OrderFlow"
# Optional queued-admission rollout:
# admission_mode = "queue"
# queue_depth_limit = 10000
```

Cloudflare's per-Workflow options work too:

```toml
[workflows.concurrency]
limit = 5                       # 1 to 4500

[workflows.default_retention]
success_retention = "3 days"    # or milliseconds
error_retention = "1 week"
```

A retention string is a whole number and a unit from `ms` to `week`; the
maximum is 30 days. In a native `of.toml` the same options are
`concurrencyLimit`, `successRetentionMs` and `errorRetentionMs`, with
retention in milliseconds.

## Where it runs

- `env.WF` is a workerd `wrapped` binding that forwards to an internal
  `wf-engine-*` service's `WorkflowBinding` entrypoint
  (`of-config/src/capnp.rs`).
- The engine is the vendored Cloudflare Workflows engine (miniflare
  `5.20260916.0-alpha` lineage, MIT — `of-config/system-workers/
  workflows/`, bytes embedded into `of-config`), running as a Durable
  Object in the tenant's workerd under the same `doStorageDir` as user
  DO classes.
- `create()` / `createBatch()` confirm engine durability (bounded status
  poll) before resolving; a timeout throws a typed
  `instance.create_unconfirmed` error instead of handing out phantom ids
  (`of-config/system-workers/workflows/wrapped-binding.of.worker.js`).
- `of workflows` lists declared workflows; `of wfop` exposes engine
  operations; `of do-snapshot` / `of do-migrate` cover the engine's
  storage like any DO class.

## Backends

The engine's storage is `localDisk` SQLite (`of-host` `doStorageDir`),
same as Durable Objects — its `uniqueKey` is server-minted
(`HMAC(pepper, "of-wf:{tenant}:{definingWorker}:{wfName}")`), never
client input.

## Control-plane deploy and operations

Control-plane mode keeps Workflow declarations in mutable plane rows, not in
the deploy-source version body. `of deploy` validates each `[[workflows]]`
entry locally, ensures the worker exists, idempotently upserts the declared
rows through the plane, and only then submits the version. The version body
therefore intentionally contains no `workflows` field; activation receives
the declarations through the cell worker view after publication.

This is deliberately not authoritative deletion. Removing a `[[workflows]]`
entry from config does not delete the plane row or its instances. Use
`of workflows delete <workflow> --worker <name> --profile <p>` to remove a
declaration explicitly. `of workflows list --worker <name>` reads the current
rows and `of workflows upsert` creates or updates one declaration. The CLI
currently exposes `className`, `binding`, `limitsSteps`, `scriptName`,
`admissionMode` and `queueDepthLimit`; the server-minted `uniqueKey` remains
stable because it is derived from defining worker plus workflow name.

Read-only observability rides the same command family:
`of workflows stats <workflow> --worker <name>` shows op counters plus the
runtime-reported instance count and storage bytes, and
`of workflows instances <workflow>` lists the engine-reported instances for
the workflow name cell-wide (the plane endpoint is keyed by workflow name,
not scoped to one worker). Both reflect the cell's latest resource sample,
which trails real time by one collection interval.

Because declaration upsert and version activation are separate plane writes,
they are not one transaction. A failed deploy can leave an earlier workflow
upsert in place. No rollback is attempted; re-running the same deploy is
idempotent and converges. Validation happens before mutation where the CLI
can prove it: malformed names/classes, same-worker `WorkflowEntrypoint`
export scanning, config env-name collisions, and conflicts with existing
workflow rows all fail before worker creation, secret writes, asset uploads
or version submission. Same-worker classes use the same lexical deploy gate
as standalone mode. A cross-worker `scriptName` class is not scanned in the
calling worker because the class belongs to the target worker; the plane
requires that target to be an active same-team worker.

`of wfop --worker <name> --workflow <name> --op <op> --profile <p>` submits
instance operations through the plane. `create` accepts optional
`--instance` and `--params`; `get` and `delete` require `--instance`;
`action` requires `--instance` plus `--action`; `sendEvent` requires
`--instance` plus `--event-type` and accepts optional `--payload`. The CLI
waits for the terminal cell operation with the common `--wait-ms` bound. A
timeout means the operation outcome is unknown and may still complete; it is
never reported as success.

## Known differences from Cloudflare

- **Per-Workflow concurrency limit and opt-in queued admission.** A
  per-Workflow coordinator DO caps active instances (default 4,500;
  `concurrency.limit` lowers it, down to 1). Cloudflare queues instances
  over the limit; OpenFlare does so only with `admission_mode = "queue"`.
  With the default `admission_mode = "reject"` behavior, `create()` over the
  cap fails with `workflow.concurrency_limit`; existing deployments keep this
  behavior when the field is absent. With `admission_mode = "queue"`
  (`admissionMode` in `of.toml` and plane declarations), `create()` instead
  persists the instance in `queued` status and the coordinator starts it in
  FIFO order when a slot is released. `queue_depth_limit` / `queueDepthLimit`
  bounds queued rows (default 10,000, max 100,000); a create beyond that
  bound fails with `workflow.queue_full`. Instances already admitted that are
  returning from a wait are never rejected at that bound; if no queued row
  fits they stay in the waiting state and retry until room opens, so a wake
  wave cannot exceed the bound or permanently block later creates.
- **Wait-time slot release in queued-admission mode.** When a running
  instance reaches a durable wait outside step execution - `step.sleep`, a
  step retry delay, or `step.waitForEvent` - it releases its active slot so a
  queued instance can start. The wait may complete at any time, but user code
  does not resume until the instance reacquires a slot; if none is free it
  re-enters the FIFO scheduler. Completion, error, termination, explicit
  delete, and terminal retention cleanup remove admissions and queue entries.
  This behavior is enabled only with `admission_mode = "queue"`; legacy
  reject mode keeps slots for the whole run. The mode is persisted with each
  instance at creation, so editing the declaration later does not rewrite the
  admission semantics of instances that already exist. Both caps are
  per-Workflow, not Cloudflare's account-wide quota.
- **No per-instance subrequest budget.** Cloudflare defaults to 10,000
  subrequests per Workflow instance (configurable up to 10 million via
  `limits.subrequests`); this runtime currently enforces only workerd's
  worker-wide per-invocation quota. Cumulative per-instance accounting
  needs engine/workerd support, so `limits.subrequests` is rejected by
  config validation instead of being accepted without effect.
- **Terminal-instance retention.** Completed, terminated and errored
  instances are deleted seven days after reaching the terminal status by
  default (`binding.of.worker.js` alarm). `default_retention`
  (`successRetention` / `errorRetention`, max 30 days) can override this
  through the signed workflow declaration. `create({retention: {successRetention,
  errorRetention}})` overrides it per instance (max 30 days).
- **Per-tenant pending-delete tombstone quota.** `delete()` commits its
  storage wipe inside the Durable Object; the host then records one
  tombstone per deleted instance (a small JSON file under the host work
  directory) so the instance's SQLite files are unlinked at the next
  safe point, never while an actor may still hold them. A tenant may hold
  at most 10,000 pending tombstones. Past that, a delete that would
  record a new tombstone is refused with HTTP 429
  (`workflow.tombstone_quota`) and logged by the engine instead of
  growing the host work volume without bound; the instance delete itself
  has already committed, and deleting an instance that already has a
  tombstone still succeeds. Reclaim at the next safe point frees slots.
- Deploy-time static gate: for same-worker classes, `class_name` must
  be a named export AND lexically `extends` a chain rooted at
  `WorkflowEntrypoint` (`of-local/src/wf_scan.rs`). Unresolvable shapes
  (`export *`, `export default`, computed bases, decorators, non-ESM
  exports) fail closed. See `examples/standalone-workflow-bad-class`.
- `script_name` may name an already-deployed worker of the same tenant
  (deploy order matters — the target must exist first); storage and
  engine ops belong to the defining worker, matching Cloudflare.
- Workflow bindings dispatch through Fetcher RPC. A workflow-declaring
  worker therefore needs workerd Fetcher RPC support: compatibility date
  `2024-04-03` or newer, or the explicit `rpc` compatibility flag on an
  older date. `no_rpc` is incompatible even on newer dates. Unsupported
  combinations fail closed at render isolation with
  `CONFIG_WORKFLOW_COMPATIBILITY` instead of starting a worker whose
  `env.WF.create()` cannot dispatch.
- Workflow `name` must match `^[A-Za-z0-9_-]{1,64}$` and be unique per
  worker; `limits.steps` is 1–100,000.
- A workflow-declaring worker never hibernates or scales to zero — the
  engine is a DO and its alarms cannot wake the host
  (`of-host/src/hibernate.rs`, `StructuralWorkflow`).
- `[[workflows]]` entries accept only `name`, `binding`, `class_name`,
  `script_name`, `limits.steps`, `concurrency.limit`,
  `default_retention.success_retention`, `default_retention.error_retention`,
  `admission_mode` and `queue_depth_limit` - anything else, including
  Cloudflare's `schedules` and `jurisdiction`, fails closed.
- `default_retention` cannot be set on an entry whose `script_name` is
  another Worker; set it in the Worker that defines the Workflow.

## Unsupported keys and error shape

- Unknown `workflows[]` keys → `OF_CONFIG_UNSUPPORTED_FIELD`
  (`workflows[0].<key>`), including `limits.<other>` than `steps`.
- `limits.steps` outside 1–100,000 → `OF_CONFIG_INVALID`.
- `concurrency.limit` outside 1-4,500, or a retention that is not whole
  milliseconds or a duration of at most 30 days → `OF_CONFIG_INVALID`.
- `admission_mode` must be `reject` or `queue`; `queue_depth_limit` is
  1..=100,000. Invalid values fail closed with `OF_CONFIG_INVALID`.
- A `class_name` that is not an exported `WorkflowEntrypoint` subclass
  fails the deploy with a typed worker error (not a wrangler schema
  error).

## Examples and tests

- `examples/standalone-workflow` — `[[workflows]]` on the vendored
  engine.
- `examples/standalone-workflow-bad-class` — the deploy gate rejecting a
  non-`WorkflowEntrypoint` class.
- `of-config/tests/workflows_emit.rs` — capnp emission tests.
- `of-config/tests/workflows_vendor.rs` — vendored-engine drift check.
- `of-local/tests/workflows.rs` — pack/declaration tests.
- `of-host/tests/workflows_smoke.rs` — end-to-end smoke test (skips
  without a real workerd).
