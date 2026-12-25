# Durable Objects failover: staged design

Status: stages 1 to 5 are implemented; everything beyond the planned path is
opt-in and default OFF. Takeover after lease expiry is covered by tests and a
drill (`of-host/tests/do_failover.rs`, `docs/do-failover-drill.md`); manual
Pod exclusion (stage 2), automatic in-cell exclusion (`[pod_auto_failover]`,
stage 3), the `of-host` liveness watchdog (`doLivenessMaxStallMs`, stage 4a)
and the cross-cell fence (operator CLI plus the controller-driven cell-op
relay, stage 5) are implemented. Design only, not implemented: warm standby
(stage 4b) and any automatic cross-cell failover detection.

## Goal

When a `of-host` Pod (or its node or disk) is lost, move its Durable Object
classes to another Pod in the same cell automatically, without split-brain
writes, losing at most the writes that had not yet been replicated to the
object store.

## Non-goals

- Zero-RPO durability. Commits are acknowledged after the local SQLite commit;
  replication to the object store stays asynchronous (`[doWal]`). A
  synchronous-durability mode, opt-in per class, is a separate design.
- Moving single objects. Placement stays per class (`uniqueKey`), following
  the tenant's worker assignment.
- Automatic cross-cell failover detection. A lost cell remains an explicit
  operator/control-plane decision (stage 5).
- Putting the object store on the commit path, or a per-object ownership
  record like upstream workerd's cluster mode. See "Why not upstream cluster
  mode".

## What already exists

| Piece | Where | Role in failover |
|---|---|---|
| Rendezvous worker→Pod assignment | `cell-controller/src/assign.rs` | Picks the takeover Pod: removing a Pod moves only its workers, each to its next-highest choice |
| Object-store CAS placement lease per class | `of-host/src/do_placement_store.rs` | `do/{uniqueKey}/placement` holds `{epoch, holder, expires_at_ms, snapshot}`; `acquire` takes `epoch+1` only after `expires + margin` |
| Renew-or-die | `of-host/src/do_placement_store.rs`, supervisor | A holder that cannot renew kills its workerd at `expires - margin`: no lease, no writes |
| Fence and frozen migration | `of-host/src/do_migration.rs` | Planned handoff: fence, wait writer dead, final snapshot, commit ref, target acquires `N+1` |
| Per-class switch pipeline | `of-host/src/do_switch_pipeline.rs` | acquire → handoff → restore → claim → record, bounded concurrency; one in-flight run per scope — an overlapping run is refused whole before any placement or restore work (`of_host_do_switch_scope_busy_total`) |
| Snapshots | `of-host/src/do_snapshot.rs` | Baseline referenced by the placement record |
| Continuous WAL replication and replay | `of-host/src/do_wal.rs` | Shrinks RPO to the tail interval; `replay_for_restore` applies the post-baseline chain, fail closed |
| Central alarm index and wake | `cell-controller/src/alarm_index.rs`, `of-host/src/do_alarm.rs` | Alarms are not tied to a Pod; a wake reaches whichever Pod now holds the tenant |

The planned path (migration) is complete. The unplanned path had these gaps;
the notes say what now covers each (all opt-in):

1. **Pod inventory is static** (before stages 2 and 3). `[[pods]]` in the controller config feeds
   `PodChannel::pods()`; a dead Pod stays in the set, so its workers are never
   reassigned.
2. **No liveness verdict** (before stage 3). `PodChannel::probe` feeds `/readyz` only; nothing
   turns repeated probe failures into "this Pod is gone".
3. **Takeover after expiry** (stage 1, now tested). A target Pod acquiring an
   expired (not fenced) lease, then restoring the last committed snapshot plus
   the dead holder's WAL chain, is covered by `of-host/tests/do_failover.rs`
   and `docs/do-failover-drill.md`.
4. **Renew-or-die only covers the lease loop** (stage 4a adds an opt-in
   watchdog). A wedged supervisor or a
   stalled workerd event loop that keeps the lease renewed while not serving
   is not detected.

## Invariants

- One writer epoch per class. The placement CAS is the only authority; the
  controller's assignment and any liveness verdict are routing hints.
- A takeover never starts before `expires + margin` of the previous holder's
  lease. The holder stops writing at `expires - margin`. The 2×margin gap
  absorbs clock skew and kill latency (`stop_write_bound_ms`).
- A Pod that is declared dead but is actually alive cannot write: it fails its
  next renew and kills its own workerd. Liveness detection can be wrong without
  causing split brain; it can only cause unnecessary failovers.
- Restore is fail closed: a broken WAL chain refuses to launch the class rather
  than serving a baseline that silently drops replicated commits.
- Process crash with the Pod and disk intact is not failover. The supervisor
  restarts workerd in place and the local SQLite is authoritative.

## Where to fail over

Same cell, next rendezvous choice. When the controller removes Pod A from the
live set, `assign_workers` recomputes the table; every worker that was on A
lands on its second-highest Pod, and no other worker moves. Every controller
replica computes the same table, so no coordination is needed.

Capacity: the cell must keep enough headroom for one Pod's tenants to land on
the survivors. Rendezvous spreads A's tenants across all survivors rather than
onto one Pod.

## Failover sequence

```text
Pod A lost
  │
  ① detect     controller: F consecutive failed probes of A
  │            (or the orchestrator reports A terminated)
  │
  ② exclude    controller drops A from the live set, recomputes
  │            assignment, delivers new PodAssignments
  │
  ③ wait       target Pod B converges; for each class that moved,
  │            acquire returns `Fenced{until_ms}` (held) until A's expires + margin
  │            (A, if alive, killed its writer at expires - margin)
  │
  ④ take over  acquire → epoch N+1
  │            restore snapshot ref from the placement record
  │            replay A's WAL chain past the baseline (fail closed)
  │            claim → serve
  │
  ⑤ route      ingress follows the new assignment
  │
  ⑥ alarms     cell alarm index wakes B for overdue alarms
  │
  ⑦ readmit    A returns: it holds no lease, is assigned nothing
               until it is back in the live set; its local class
               dirs are stale and are discarded, never re-served
```

RTO ≈ detection time + remaining lease time + margin + restore time. The lease
term dominates for small tenants; snapshot size and WAL replay dominate for
large ones.

RPO = commits newer than the last uploaded WAL segment (about `[doWal]
tickMs` plus upload time) when A's disk is lost. If the last writer's
disk survives and that pod comes back first (local stamp ==
`writer_epoch`), nothing is lost. A pod returning with an older stamp
and divergent bytes fails closed instead of serving its pre-takeover
copy (stage 2 stale-dir guarantee). An epoch that never commits a
snapshot extends the RPO to all of its commits on disk loss, because
I1 then vetoes WAL replay against the older snapshot epoch (see
`docs/bindings/durable-objects.md`, "Snapshot, WAL and writer
lineage").

## Stages

1. **Takeover after expiry: tests and drill.** Done.
   - Integration test: holder A stops renewing (no fence). B's acquire is
     refused until `expires + margin`, then gets `N+1`, restores snapshot plus
     A's WAL chain, and serves every commit A had uploaded.
   - Test: A is alive but partitioned from the store. A kills its writer before
     B can acquire, and A's late WAL uploads under epoch N are never referenced.
   - Drill doc like `docs/d1-failover-drill.md`: `docs/do-failover-drill.md`.
2. **Manual failover.** Done.
   - Operator exclusion over the existing cell-ops pull channel (the same
     path as `CACHE_PURGE`): op kinds `POD_EXCLUDE` and `POD_READMIT` with
     payload `{"podId": "<id>"}`, and `POD_EXCLUSION_LIST` (no payload) to read
     the state. The ack result is `{"excluded": [...], "live": [...]}`.
     The control plane emits these ops; they stay PENDING if the controller
     has no `[[pods]]` configured. No ack capability bit was added (it would
     change the wire fixtures); an old controller simply never acks them.
   - Live pod set = configured pods minus excluded. It is enforced at the
     `PodChannel` layer (`ExcludingPodChannel`), so `assign_workers`, delivery
     and probes all see the same set. An apply to an excluded pod is refused
     (`UnknownPod`). Excluding an unknown pod or the last live pod is refused,
     and both ops are idempotent.
   - The excluded set persists in `do-pod-exclusions.json` (mode 0600) in the
     cell state dir (the revision fence file's parent, else `cron_state_dir`),
     so it survives a restart. Controller replicas must share that dir, as
     they already do for the revision fence, to see an identical set. A
     corrupt or wrong-version file makes the controller refuse to start.
   - An identical replay of an applied revision only short-circuits while the
     assignment table covers exactly the live pods; an exclusion or readmit
     re-converges the same revision (per-pod delivery marks keep unchanged
     pods a no-op).
   - Per-class takeover status in the cell report
     (`resources.durableObjects[worker][class].takeover`, see
     `docs/cell-report.md`): `waiting-for-lease` (probe tenant failure
     `do-placement-unavailable`), `restoring` (assigned pod not ready),
     `serving` (assigned pod ready, no failure), `failed` (any other tenant
     failure). Unreachable pods contribute nothing (status stays unknown).
     The status is per owning tenant, not per instance.
   - of-host stale-dir guarantee (tests
     `returning_pod_with_older_epoch_dir_fails_closed_without_touching_data`
     and `writer_lineage_x_y_x_newer_returning_dir_fails_closed`):
     a pod whose local class dir is stamped (`<uniqueKey>.lease-epoch`) with an
     epoch older than the committed snapshot's epoch, or older than the
     record's last writer epoch (lineage X->Y->X where Y never committed a
     snapshot, so the snapshot comparison alone misses the returning dir),
     treats that marker as a
     stale-provenance hint, never as permission to destroy the bytes. A damaged
     or byte-identical baseline-shaped dir is restored from the store; a
     healthy divergent dir is ambiguous (the marker write itself may have
     failed) and the switch fails closed with the dir untouched rather than
     serving possibly stale data or replacing possibly newer data. A dir with
     no epoch marker (pre-marker or unknown origin) is NOT force-replaced: it
     is kept only if it is exactly a past restore product or a live dir, and a
     corrupt one is re-pulled. Every holder of this build must write the marker
     before launch; a marker write failure is a retryable launch failure.
     Replaced dirs are retained as rotated
     `<uniqueKey>.replaced-bak.<epoch>-<ms>` generations for operator recovery.
     Rotation keeps the newest two generations; older generations are pruned
     when total backup bytes exceed 2 GiB, but the generation just swapped
     out is never deleted by the byte cap.
3. **Automatic in-cell failover (opt-in per cell).** Done, default OFF.
   - Config `[pod_auto_failover]` in the controller TOML (module
     `cell-controller/src/pod_auto.rs`, same shape as `[d1sql].auto_failover`).
     Nothing runs unless `enabled = true`, and it needs at least 2 `[[pods]]`.
     Keys: `failure_threshold` (default 3, 1..20), `recovery_threshold`
     (default 5, 1..100), `cooldown_secs` (default 300, 30..86400),
     `max_excluded` (default 1, 1..16), `probe_interval_secs` (default 10,
     2..300). Unknown keys and out-of-range values refuse startup.
   - Liveness is `PodChannel::probe` on the raw channel (so excluded Pods are
     still probed). Only a probe error counts as a failure; a Pod answering
     `ready = false` is alive (restoring). `failure_threshold` consecutive
     failures exclude the Pod through the stage 2 exclusion set, so the live
     set, persistence and takeover reporting are shared with the manual path.
   - `cooldown_secs` is a global spacing between automatic actions (exclude or
     readmit), bounding churn from a flapping Pod.
   - A Pod re-enters only after `recovery_threshold` consecutive passing probes
     and an elapsed cooldown, and only if the exclusion is recorded as
     auto. Operator exclusions are never auto-readmitted. The source (operator
     or auto) is persisted per Pod in the exclusion file (`auto` list, a subset
     of `excluded`, omitted when empty), so ownership survives a controller
     restart; files without it read as operator exclusions. An operator
     exclude of an auto-excluded Pod (or readmit then re-exclude) makes it an
     operator exclusion. The auto readmit re-checks the source under the file
     lock, so it cannot undo an operator exclusion made since the probe.
   - `max_excluded` counts operator exclusions too. Losing most of a cell is
     more likely a controller-side partition than mass Pod death, so the cap
     fails closed. The last live Pod is never excluded (store refusal).
   - Exclusion-file updates take an flock on `do-pod-exclusions.json.lock`, so
     replicas on one host sharing the state dir do not lose each other's
     writes. The lock does not coordinate decisions, and it does not span
     hosts (a state dir on a network filesystem may not honour flock). Each
     replica runs its own loop: run auto failover on ONE active controller,
     or accept that racing decisions can briefly exceed `max_excluded` by one
     per extra replica. A wrong exclusion only causes unnecessary moves; the
     placement lease still prevents split brain.
   - Same shape as D1 stage 3 (`docs/d1-failover.md`).
4. **Faster takeover (optional).**
   - **(a) Liveness watchdog in `of-host`. Done, default OFF.**
     - Config: `supervisor.doLivenessMaxStallMs` (absent = off; otherwise
       `>= 3 * monitorIntervalMs` and `<= 600000`, else startup is refused).
       Maps to `SupervisorParams::do_liveness` (`DoLiveness { max_stall }`).
     - Two signals, either one withholds renewal of the ACTIVE generation's
       placement leases: (1) workerd: no successful private-socket probe for
       `max_stall`. The probe runs off the actor on the monitor cadence, against
       the runaway heartbeat endpoint when it is rendered (`limits.runaway`),
       else the waitUntil endpoint. A generation's clock starts at its first
       observation, so a new generation is never born stalled. (2) Actor loop:
       the lease service ran more than `max_stall` after the wake it had armed.
     - Withholding is a synthetic transient renew failure, not a release. It
       goes through the existing renew-failure path: `Fenced`/`Precondition`
       handling is untouched, the writer survives until `kill_due`, a re-check
       is armed, and past `kill_due` the writer is killed. A proof arriving
       before `kill_due` resumes renewal. The lease is never fenced early, so
       no other Pod acquires before `expires + margin` (the invariant holds).
     - Metric: `of_host_do_liveness_withheld_total{tenant,signal}` counts
       renewals actually withheld (inside the renew window), not stalled ticks.
     - Fail-open when blind: if the active generation renders neither a
       heartbeat nor a waitUntil endpoint, the watchdog has no signal, never
       withholds, and logs one warning per tenant actor.
     - Limits (be honest): the actor-loop signal is weak by construction,
       since renewals run on the same actor, so it only catches a loop that
       recovers late. The workerd signal depends on the probe endpoint
       answering on a healthy workerd; the waitUntil-endpoint fallback is not
       verified against a real workerd here, so choose `max_stall` generously
       and enable per host after checking the metric stays at zero. Draining
       generations are not withheld. Pick `max_stall` below
       `lease TTL - renew margin - kill margin`, or the writer is killed by
       the normal kill path before the watchdog can matter.
   - **(b) Warm standby per class. Design only, NOT implemented (no code,
     default behavior unchanged).** The next rendezvous Pod would tail the WAL
     segments continuously so takeover replays only the last tail. It was not
     built because it cannot be done safely in this step:
     - The standby must hold NO lease and never write. It reads the committed
       snapshot and WAL segments of a class it does not own, into a separate
       `warm/<uniqueKey>` dir (never the live dir, so a marker-less or
       stale-epoch dir cannot be confused with the live one).
     - Which Pod is "next" must come from the same rendezvous order the
       controller uses (`assign.rs`) with the current live set, and must
       follow stage 2/3 exclusions. This needs a controller-to-pod hint that
       does not exist today (the pull channel carries no such op).
     - Promotion must still go through `acquire` (`N+1`) and re-validate the
       warm dir against the committed snapshot epoch and the WAL chain head
       (a broken or ahead-of-store chain discards the warm dir and does a
       normal restore). The warm dir is only ever a cache.
     - Needs bounded cost controls (per-class cap, byte budget, poll interval)
       and a metric for lag, default off per cell.
     - Prerequisite groundwork to do first: a read-only WAL tail primitive in
       `do_wal.rs` (list segments after a given sequence, verify chain) with
       tests; then the warm dir lifecycle; then the controller hint.
5. **Cross-cell failover. Operator-declared only, done.** There is no
   automatic lost-cell detection and none is planned in this change. An
   operator/control-plane decision to declare a cell lost can now reach the
   fence through the cell-op channel; the host fence itself remains
   synchronous and explicit.
   - Operator command `of do-failover-fence --root <dir> --worker <name>
     --class <uniqueKey> [--tenant <id>] --expect-epoch <n> --reserved-for
     <targetHolderId>` (`--tenant` defaults to `local`), next to `do-snapshot` / `do-migrate`. It POSTs
     `/v1/do/failover-fence` on the loopback control listener of a
     surviving `of-host` that shares the placement object store with the
     lost cell (`Migrator::failover_fence`, `of-host/src/do_migration.rs`).
     Like every non-probe control route it requires the host's bearer
     token (`control-token` beside the desired envelope); `of` reads it
     from the root's of-host config.
   - Semantics are `fence_for_failover`: a dead-marker plus a reservation of
     `epoch+1` for the named holder, like `do-migrate`'s fence stage, but with
     no final snapshot, and the marker keeps the old lease's `expires_at_ms`.
     The restore baseline is the dead holder's last committed snapshot plus
     its uploaded WAL chain, as in stage 1. RPO is the holder's un-uploaded
     tail.
   - The target cell's normal converge (the control plane moving the tenant's
     cell assignment) gets `Fenced` until the old `expires + margin`, then
     acquires `N+1` and restores. The fence does not shorten the wait: nobody
     waited for the old writer to die, so the lease term is what guarantees
     it stopped. What the fence adds is that the old holder can no longer
     renew, and that every other acquirer, including the fenced source
     respawning, gets `Reserved` until `reserve_ms` past that point (the
     reservation auto-releases, so an abandoned failover cannot wedge the
     class).
   - HTTP statuses: 200 ok (including `noRecord: true` in the controller
     form when the class has no placement record and nothing was written),
     400 (idempotency header `x-of-do-migrate-key` mismatch or bad form
     fields), 409 precondition (epoch moved, local holder, no record in the
     operator form, other target, or live foreign cell), 503 store error,
     500 internal.
   - Fails closed: `--expect-epoch` must equal the record's epoch (a record
     already at a live `N+1` is never fenced); `--reserved-for` is required
     (no self-reserve default for a lost source); a class held by the host
     serving the request is refused (use `do-migrate`, which snapshots); an
     already fenced record is an idempotent no-op for the same target and a
     refusal for another unexpired target. The call is audited (warn log
     `do failover FENCE by admin`, metric `of_do_failover_fence_total`).
   - If the "lost" holder is actually alive but partitioned, its next renew is
     `Fenced` and it stops its writer. Only run this for a cell you have
     declared lost. Fencing with the holder still serving is a split-brain
     risk only if its store access is intact AND it ignores `Fenced`, which the
     supervisor does not.
   - The `holder` id is the `ManifestDoPlacement` holder of the target host
     (its placement identity), not the cell name.
   - Controller-driven form: the control plane cannot know either a target
     process holder id or the current placement epoch. It therefore sends
     `DO_FAILOVER_FENCE` with payload `{workerId,classKey,lostCellId}` on the
     cell-op channel. The target cell-controller validates the op against
     its installed signed desired snapshot, resolves the tenant id there,
     and rendezvous-picks a non-excluded loopback pod just like delivery.
     It POSTs `/v1/do/failover-fence` with
     `{tenantId,workerId,uniqueKey,expectHolderCell:lostCellId,
     reserveForSelf:true}` and idempotency key
     `{tenantId}:{workerId}:{uniqueKey}:cell:{lostCellId}`.
   - For that form the host fences only a live holder whose id belongs to
     `<lostCellId>:` at whatever epoch it currently holds, refuses to fence
     the serving host's own cell or steal another cell's unexpired
     reservation, and reserves `epoch+1` for the serving host's own exact
     holder. An unexpired reservation for an earlier process of the same
     cell is renewed for the current process; exact replay is a no-write
     idempotent success. A missing record returns
     `{fencedEpoch:null,targetEpoch:null,noRecord:true}` and writes nothing.
   - The cell op ACK carries only the public epochs and booleans
     (`fencedEpoch`, `targetEpoch`, `alreadyFenced`, `noRecord`). Host
     holder identity remains in the host audit log/response and is not sent
     to the control plane. Negative mappings are typed as `precondition`
     (409), `store` (503) or `internal` with endpoint, bucket, credential
     and holder details stripped.
   - A cell advertises `doFailoverFence` only when the relay exists and
     every live pod proves the same shared placement store. The cell ACK
     separately reports `doPlacementStore` as a credential-independent
     sha256 fingerprint of the normalized endpoint/bucket/prefix plus the
     snapshot/WAL booleans; local placement, older hosts, missing probes or
     mixed store fingerprints omit it and mask the failover bit. Mixed
     snapshot/WAL support keeps the shared fingerprint but reports only the
     behavior every live host supports.
   - Not covered: running it against a real two-cell deployment and the
     control plane's assignment move (both outside this repo's tests).
     The fence logic and the HTTP route (status codes, idempotency) are
     tested; the `of` request builder is unit tested, but its TCP call to a
     live listener is not.

## Cost

Every replicated class renews its placement record about once per
`leaseMs - 2×margin`. The cost grows with live classes, not with traffic. An
idle tenant that hibernates releases its classes and stops renewing. If renew
traffic grows too large, one option is a per-Pod heartbeat with per-class
records that point at it, the same split upstream uses with node leases and
`own.json`. Do that only if measurements show it is needed.

## Why not upstream cluster mode

Upstream workerd's cluster mode (`ClusterConfig`) solves the same problem with
different trade-offs:

| | Upstream cluster | This design |
|---|---|---|
| Commit ack | after the object-store PUT plus an `own.json` epoch recheck | after local commit |
| RPO | 0 | WAL tail interval on disk loss |
| Ownership | per object, any instance can own any object | per class, follows tenant assignment |
| Membership | node lease in the bucket every 3s, plus LIST | controller liveness; no bucket traffic |
| Idle cost | about 70–80k bucket requests per node per day | lease renewals only for live classes; 0 when hibernated |
| Multi-tenancy | one cluster is one trust domain | per-tenant processes, signed assignments |
| Scale to zero | no; nodes must stay up to hold leases and adopt alarms | yes |

For self-hosted users, losing a few seconds of writes only on disk loss is the
right default. A zero-RPO mode, if added, should be opt-in per class.

## Tests

- Expired-lease takeover restores snapshot plus WAL chain (stage 1).
- Partitioned holder self-kills before takeover; its late segments are never
  referenced (stage 1).
- Broken WAL chain refuses launch, with the marker kept for retry (existing
  `do_wal` fail-closed path).
- Controller exclusion moves only the excluded Pod's workers
  (`cell-controller/src/assign.rs` rendezvous tests;
  `cell-controller/tests/pod_exclusion_failover.rs`).
- Exclusion persistence, shared state dir, fail-closed corrupt file, and the
  op executor round trip (`cell-controller/src/pod_exclusion.rs` unit tests).
- Returning pod with an older-epoch local dir is replaced from the store
  (stage 2, `of-host/tests/do_failover.rs`).
- Writer lineage X->Y->X with Y never committing a snapshot (issue
  #441, `do_switch_pipeline::tests::writer_lineage_x_y_x_*`): a
  returning dir stamped before `writer_epoch` with healthy divergent
  bytes fails closed untouched; a fresh-disk restore serves only the
  X snapshot (I1 vetoes replay when snapshot epoch != `writer_epoch`).
- Flapping Pod: cooldown prevents assignment churn (stage 3,
  `pod_auto::tests::flapping_is_bounded_by_cooldown`).
- `max_excluded` stops a controller partition from excluding the whole cell
  (stage 3, `pod_auto::tests::max_excluded_caps_exclusions_including_operator_ones`).
- Failure threshold, streak reset, recovery threshold, operator exclusions left
  alone, last live Pod kept (stage 3, `pod_auto::tests`).
- Manual cross-cell fence (stage 5, `of-host/tests/do_failover.rs`):
  `failover_fence_lets_target_take_over_before_expiry_and_restore` (target takes
  `N+1` mid-lease, restores snapshot plus WAL chain, third cell and source
  respawn get `Reserved`, source renew is `Fenced`, idempotent re-drive, wrong
  epoch refused) and
  `failover_fence_refuses_local_holder_missing_record_and_moved_on`; the route:
  `failover_fence_http_route_status_codes_and_idempotency`.
- Controller-driven cross-cell fence (stage 5): same-cell holder fencing and
  foreign-cell refusal (`failover_fence_for_cell_fences_current_epoch_and_refuses_other_cells`),
  restart renewal (`failover_fence_for_cell_renews_same_cell_reservation_after_restart`),
  missing records (`failover_fence_for_cell_missing_record_writes_nothing`),
  and the HTTP form/idempotency/null-epoch contract
  (`failover_fence_http_controller_form_statuses_idempotency_and_no_record`).
  The cell-op relay, typed ACK mapping and journaled redelivery are in
  `cell-controller/src/do_failover.rs`; capability aggregation is in
  `cell-controller/tests/do_placement_capability.rs`.
- Liveness watchdog (stage 4a, `supervisor::tests::do_liveness_*`): off by
  default renews as before; healthy renews; workerd stall withholds renewal
  and the writer survives before `kill_due`; recovery resumes renewal; a failed
  probe is never proof; a stall inside the kill margin kills the writer; actor
  lateness withholds renewal; proofs are per generation. Config bounds:
  `config::tests::do_liveness_config_default_off_and_bounded`.
