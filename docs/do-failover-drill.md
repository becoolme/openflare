# Durable Objects failover drill (staging cell)

Controlled loss of one `vrt-host` Pod that holds Durable Object classes.
Stage 1 of `docs/do-failover.md`: the takeover is by lease **expiry** with
no fence, and the new holder is chosen by the controller's assignment (a
`POD_EXCLUDE` op, or `[pod_auto_failover]` if enabled; stages 2 and 3). Run it in a staging cell with
object-store placement (`placement.backend` of `fs` or `s3`, with `lease_ms` and
`clock_skew_margin_ms`) and `[doWal]` replication enabled.

The same two scenarios run as automated tests in
`vrt-host/tests/do_failover.rs` (`cargo test -p vrt-host --test do_failover`);
this drill checks them against real Pods, a real bucket and real clocks.

## Preconditions

- At least two Pods in the cell, a tenant with a DO class whose worker is
  assigned to Pod A, and the cell controller able to reassign it to Pod B.
- Placement lease `lease_ms` and `clock_skew_margin_ms` known. The takeover
  floor is `lease_ms + clock_skew_margin_ms` after A's last renew.
- A DO write you can repeat (an increment or an append) and a read that
  shows its state.
- Read access to the bucket's `do/{uniqueKey}/placement` object.

## Drill A: Pod lost, lease expires

1. Write N values through the DO. Wait one `[doWal]` tick so they are
   uploaded, and record the placement record (`epoch`, `holder`,
   `expires_at_ms`, `snapshot`, `writer_epoch`).
2. Write one more value and stop Pod A within the same tick (kill the
   process, not a graceful drain). That last value is inside the RPO window.
3. Reassign the worker to Pod B (exclude Pod A with `POD_EXCLUDE`).
4. On B, until A's `expires_at_ms + clock_skew_margin_ms`:
   - the launch is refused fail closed, with the log line
     `do placement acquire failed; refusing to launch (fail closed)` and a
     `remaining_ttl_secs` field counting down;
   - the tenant's `last_error` is `do-placement-unavailable`;
   - the placement record is unchanged (still A's epoch).
5. After the barrier, B launches. Verify:
   - the record's `epoch` is A's epoch + 1 and `holder` is B;
   - `writer_epoch` equals the new epoch once B has claimed;
   - the N uploaded values are all present; the final un-uploaded value may
     be missing (that is the RPO, not a failure).
6. Restart A. It must not take the class back: its acquire is refused while
   B holds the lease. (Discarding A's stale local class directory on return is
   part of the design, `docs/do-failover.md` step 7, and is not yet verified
   here.)

Expected RTO: remaining lease time + margin + restore time. A takeover that
starts before `expires + margin` is a bug.

## Drill B: partitioned holder

1. Same baseline as drill A, Pod A alive and serving.
2. Cut A's access to the bucket (network policy or firewall on A only). Keep
   B reachable.
3. Watch A: renews fail from `expires - 2×margin`, and A kills its workerd by
   `expires - margin`. Confirm A stops answering writes before B's earliest
   acquire (`expires + margin`).
4. Reassign to B and confirm it takes `epoch + 1` only after the barrier and
   restores the pre-partition state (writes made on A during the partition
   are not served by B).
5. Heal the partition. A's late WAL segments may appear under the old epoch
   prefix (`do/{uniqueKey}/wal/.../{old epoch}/`), but:
   - A's next renew or snapshot commit is rejected as fenced;
   - the placement record still points at B and at a baseline that B
     accepts;
   - restoring the class again on any Pod ignores the old-epoch segments.

## Drill C: lost cell, operator fence (stage 5, manual)

Use when a whole cell is declared lost and you do not want to wait out the
lease. Never automatic. Needs a surviving `vrt-host` in another cell that
shares the placement object store, and the target cell's placement holder id.

1. Baseline as drill A: write N values, wait one `[doWal]` tick, record the
   placement record (`epoch`, `holder`, `expires_at_ms`).
2. Declare the cell lost (stop it, or cut it off). Confirm from the bucket
   that the record still shows the old holder.
3. Fence from a surviving host, with the epoch you recorded:

   ```
   of do-failover-fence --root <dir> --worker <name> --class <uniqueKey> \
     --tenant <id> --expect-epoch <epoch> --reserved-for <targetHolderId>
   ```

   Expected: `ok: true`, `fencedEpoch` = your epoch, `targetEpoch` = epoch + 1,
   `previousHolder` = the lost holder. Re-running with the same arguments
   returns `alreadyFenced: true`. A `409` means the epoch moved, the class is
   held by the host you called, or another target holds the reservation.
4. Move the tenant's cell assignment to the target cell (control plane). The
   target's launch is refused `Fenced` until the old lease's `expires +
   margin` (at most one lease term after the fence; the supervisor retries),
   then acquires `epoch + 1`. A launch on any other holder is refused
   `Reserved` until `reserve_ms` past that point.
5. Verify as drill A step 5: record `epoch` = old + 1, `holder` = target,
   uploaded values present, only the un-uploaded tail may be missing.
6. If the lost cell returns, its renew is `Fenced` and its writer stops; discard
   its stale local class directory.

Rollback before step 4: wait for the reservation to lapse (`reserve_ms`), after
which the class is acquirable by any holder, including the original one.

## Rollback / stop

- To abort mid-drill, reassign the worker back to A only while A still holds
  an unexpired lease. After expiry, B owns the class: let B serve and
  discard A's local copy.
- Do not edit or delete the placement object by hand. If a takeover is stuck,
  check that the Pod clocks agree to within `clock_skew_margin_ms` and that B
  can read and write the bucket.
- A class whose WAL chain is broken refuses to launch rather than serving a
  baseline that drops replicated commits. Keep the marker, inspect the
  `do/{uniqueKey}/wal/` listing and retry; do not accept a baseline unless
  you accept the data loss.
