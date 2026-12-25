# Runtime alerts and first response

Rules live in `deploy/alerts/openflare-runtime.yaml`; the drill for D1 is
`docs/d1-failover-drill.md`.

## D1 promotion

- **OpenflareD1PromoteFailures / AutoPromoteFailures**: check
  `of_cell_d1_promote_total{outcome="failed"}` in the cell-controller log for
  `OF_PROMOTE_*`, verify the follower is caught up and the object store is
  reachable. Automatic failover stops after `cooldown_secs`; do not force a
  retry sooner.
- **AutoProbeFlapping**: inspect the writer `/healthz` and network path. A
  flapping writer can promote repeatedly; raise `failure_threshold` or disable
  `auto_failover` until the writer is stable.

## DO alarms and gates

- **AlarmWakeFailures / AlarmUnassigned**: a due alarm has no serving pod or the
  pod wake path is failing. Check `of_cell_do_alarm_wake_total`,
  `/v1/do-alarm/wake` status and tenant assignment. Unassigned alarms keep the
  class unsafe, so the tenant stays resident (fail safe).
- **AlarmsStuckDue**: the index still has due entries but no successful wake.
  Check the pod control listener, the `WakeSourceKind::Alarm` wake metric and
  the class `_cf_ALARM` scan.
- **DoClassDegraded**: a DO class failed to launch (lease, restore or
  integrity check) and the tenant now serves without it; calls to that class
  fail with retryable `do_class_unavailable` (an uncaught call in a fetch
  handler returns `503` with `Retry-After: 1`) while the rest of the tenant
  serves. A background probe retries the
  class with backoff (1 min doubling to 30 min) and switches the tenant back to
  the full generation once it passes. If the class is left out again by the
  real launch, the backoff is kept and escalated; it resets only after the full
  generation has served without left-out classes for 5 minutes. Check the host
  log for `do degrade probe failed` (stage and error) and `do classes left out
  again after probe recovery` (streak and backoff), `/readyz` `degradedDo`,
  `of_host_do_degrade_probe_total`, and
  `of_host_do_degrade_redegrade_streak`. A new deploy of the tenant retries at
  once.
  The class data stays exportable through `/v1/do/export`, which reads the
  committed snapshot and WAL from object storage.
- **DoRestoreIntegrityUnfinished**: the 5 s local restore check kept a
  database on `PRAGMA quick_check` alone because `integrity_check` ran out of
  budget, so an index that disagrees with its table could still be served.
  Once the generation installs, a background task re-runs the full
  `integrity_check` without the 5 s limit. Check
  `of_host_do_restore_integrity_recheck_total` for its verdict and the host log
  for `background integrity_check` (class, database, reason).
- **DoRestoreIntegrityDamaged**: the background re-check proved a local DO
  database damaged. The class is flagged in the log and the host serves
  whatever the launch kept; stop writes and restore or export the class
  through the normal snapshot tooling before it snapshots again.
- **DoSnapshotIntegrityUnfinished**: a DO snapshot committed after the
  periodic 60 s (or final 5 s) `integrity_check` budget ran out, on
  `quick_check` alone. Its page structure is sound, but an index may be
  inconsistent; a later restore runs the full check again (and the
  background re-check above if that is also cut off). Check
  `of_host_do_snapshot_check_unfinished_total` and the host log for
  `do snapshot integrity check ran out of time`.

## Scale-to-zero / alarm wake latency

- **AlarmWakeSlow**: p95 of `of_host_wake_seconds{source="alarm"}` is above
  30 s. Check pod CPU/startup time and `of_host_wake_total{source="alarm",
  outcome!="ok"}`. `[scaleToZero].alarmWakeGraceMs` only keeps an already
  Ready tenant awake; raising it does not speed up workerd boot.

## Edge rate limits

- `of_host_edge_rate_limit_untracked_total{tenant_id}` counts requests that a
  rate-limit rule let through without counting them. Each of-host process keeps
  at most 10,000 rate-limit entries per team and 100,000 in total, in memory.
  When the table is full and the entries it examines are all still limiting
  their clients, a request from a new address passes untracked. Addresses that
  already have an entry stay limited.
- A steady increase means requests are arriving from more addresses than the
  table can hold, usually a distributed flood. Add a firewall rule or filter
  upstream; the table recovers on its own once the entries cool down.

## General

- Gates are advisory only until they expire; an expired/missing gate keeps DO
  tenants resident. Alert on the generation of *unsafe* gates only when it
  persists, not on a single sample.
