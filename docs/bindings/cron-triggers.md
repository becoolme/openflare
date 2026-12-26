# Cron Triggers

`triggers.crons` schedules delivered to the worker's `scheduled()`
handler by the cell's cron runner.

**Status: Drop-in**

## Wrangler configuration

From `examples/standalone-cron/wrangler.jsonc`:

```jsonc
{
  "triggers": { "crons": ["* * * * *"] }
}
```

Native `of.toml` equivalent:

```toml
[[crons]]
scheduleId = "cron:edge-api:0"
expression = "*/15 * * * *"
```

## Where it runs

- `cell-controller`'s `CronRunner` (platform) or the `of serve` cron
  loop (standalone, 30 s tick) walks the signed desired snapshot once
  per minute and fires each matching schedule.
- Delivery: `POST /v1/cron/trigger` on the host's loopback control
  listener → `sock-cron-<workerId>` → `facade-cron-<workerId>` →
  `env.TARGET.scheduled()` — the only workerd mechanism that produces a
  real scheduled event (`of-host/src/cron_trigger.rs`). Ingress HTTP
  posts to `__of/scheduled` or `/cdn-cgi/handler/scheduled` hit
  `fetch`, never `scheduled`, so the channel cannot be forged from
  outside.
- The runner claims each `(workerId, versionId, scheduleId,
  scheduledTime)` in a durable log (`FileTriggerLog`) — at-most-once per
  minute slot — and the host dedupes again on the
  `x-of-cron-idempotency-key` header, so a lost response cannot
  double-fire.
- A cron trigger wakes a hibernated tenant (`WakeSourceKind::Cron`).

Runtime requirement: `facade-cron-<workerId>` carries the
`$experimental` `service_binding_extra_handlers` flag (it enables
`Fetcher.scheduled()`), so workerd only loads the rendered config with
`--experimental` on argv. The derivation lives in
`of_config::launch_args` and is shared by the serve path
(`of-host::assemble`) and the deploy-time config check
(`of-local` preflight) — a cron-only tenant must never need an
operator-supplied flag.

## Backends

None — no data plane. The claim log (`cron-claims.json`) and the
single-instance lease fencing epoch (`cron-lease-epoch.json`) live
under the state root (`state/cron`) and must survive process restarts;
the schedule source of truth is the signed `compute.desired` snapshot.

## Cell-controller Cron leases

A production `cell-controller` picks its lease backend with
`[cron_lease] type = "..."` in `cell-controller.toml`. Without a
`[cron_lease]` section it uses the single-replica file lease, and
`replicas > 1` fails closed (cron is disabled rather than electing every
replica).

```toml
# One cell's controller replicas elect a leader through a Kubernetes Lease.
[cron_lease]
type = "kubernetes"
namespace = "of-system"
lease_name = "of-cron-leader"
lease_seconds = 40
```

```toml
# Cells that share a storage domain agree on one owner per worker schedule.
[cron_lease]
type = "objstore"
lease_seconds = 120

[objstore]
backend = "s3"
[objstore.s3]
endpoint = "https://s3.internal:9000"
region = "of"
bucket = "of-prod"
access_key_file = "/secrets/access-key"
secret_key_file = "/secrets/secret-key"
prefix = "team-a"
conditional_writes = true
```

### Object-store leases

`[cron_lease] type = "objstore"` keeps each hold in the shared
`[objstore]` backend (the bucket/prefix shared by the cells in one
storage domain). It requires `[objstore]` with a configured `fs` or
`s3` backend; S3 requires `conditional_writes = true` because acquire
and renew are conditional writes (`If-None-Match: *` on create,
`If-Match` with the observed ETag on renew/takeover). Any store error or
corrupt record is lease loss (fail closed).

- The object key is per worker Cron `(tenant, worker, schedule)`, not per
  cell, and the stored holder is
  `<cell_id>/<cron_holder>/<lease_instance>`. The lease instance is unique
  to one lease-store instance (normally one controller process start), so
  overlapping controllers that reuse an explicit `cron_holder` cannot
  renew each other's records. A restarted or replacement controller is a
  new instance even when `cron_holder` is unchanged: it does not renew the
  predecessor's unexpired record, and instead takes over after expiry (or
  immediately when a newer placement generation allows it). Two cells
  sharing a bucket/prefix can therefore run different workers in parallel
  while a given schedule fires on only one cell.
- The record carries the worker's `placementGeneration` from
  `compute.desired`. A move increments it; a cell whose desired snapshot
  shows a newer generation may take an unexpired hold, and the old holder
  loses on its next renewal even when it can no longer reach the control
  plane but can still reach the bucket. Every takeover (expiry or newer
  placement generation) increments the schedule's epoch, which of-host's
  per-schedule `leaseEpoch` fence uses to reject a stale trigger.
- TTL trade-off: without cross-cell fencing, the desired-state snapshot
  lifetime had to stay short to bound duplicate firing after a move,
  which also shortened how long a cell could keep serving through a
  control-plane outage. With object-store leases, `placementGeneration`
  handles move handover immediately (the target takes the hold and the
  old holder loses on its next renewal), so the snapshot lifetime no
  longer has to be squeezed for that. `lease_seconds` is the hold
  lifetime: keep it comfortably above `poll_interval_secs` (the renewal
  cadence) so transient store latency or errors do not expire a live
  hold, and short enough that when a holder stops renewing without a
  newer generation, another cell can take over within the intended
  failover bound.
- Cells with a local file store, or without a shared object store, keep
  the single-replica or Kubernetes behavior above.

## Known differences from Cloudflare

- Expressions use Cloudflare's 5-field cron format (`min hour dom mon dow`,
  names `JAN`-`DEC` / `SUN`-`SAT`, `*`, lists, ranges, and steps), at minute
  granularity — validated at deploy in `snapshot-protocol`'s
  `compute_desired`. Numeric weekdays follow Cloudflare's mapping: `1` is
  Sunday through `7` Saturday; `0` is invalid. Cloudflare's day modifiers
  `L`, `LW`, `nW`, `dL`, and `d#n` are supported. There is no seconds field.
  Other syntax such as `?` or a year field is rejected during validation.
- Standalone derives `scheduleId` deterministically (`cfg:{name}:{i}`)
  from the wrangler `triggers.crons` array index.
- `scheduledTime` is the canonical minute the cron fires on; the worker
  sees it and the expression in the event payload.
- Upstream timeout for the scheduled call tracks ~Cloudflare's cron
  wall-clock bound (`of-host/src/cron_trigger.rs`).

## Unsupported keys and error shape

- `triggers` may only contain `crons` — anything else (e.g.
  `triggers.queue`) → `OF_CONFIG_UNSUPPORTED_FIELD`.
- `crons` must be an array of non-empty strings → `OF_CONFIG_INVALID`.
- An invalid expression fails desired-state validation
  (`invalid cron expression`).

## Examples and tests

- Supported modifiers: `0 0 L * *` (last day), `0 0 LW * *` (last
  weekday), `0 0 15W * *` (weekday nearest the 15th), `0 18 * * 6L`
  (last Friday), and `0 0 * * MON#2` (second Monday).
- `examples/standalone-cron` — `* * * * *` trigger writing to D1 as a
  durable side effect.
- `of-host/tests/cron_smoke.rs` — cron end-to-end smoke test (skips
  without a real workerd).
- `cell-controller/src/cron.rs` — runner, matcher, claim log and
  transport (unit-tested expression matcher).

## Changelog

- 2026-12-24: Document `[cron_lease] type = "objstore"` per-worker-schedule leases, placement-generation handover and the TTL trade-off.
- 2026-11-20: Align numeric weekday matching and validation with Cloudflare (`1` = Sunday, `7` = Saturday).
- 2026-11-20: Add Cloudflare cron day modifiers `L`, `LW`, `nW`, `dL`, and `d#n` to validation and scheduling.
