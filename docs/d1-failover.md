# D1 failover: staged design

Status: stages 1-4 implemented (manual promotion, provider routing, opt-in
automatic failover, object-store writer takeover).

## Goal

Promote a verified follower to writer after the current writer is fenced or
unreachable, without split-brain writes, and let the provider route reads back
to the new writer.

## Invariants

- One writer epoch at a time. Every commit carries `(epoch, lsn)`; readers and
  writers reject stale epochs.
- Promotion is a CAS on the object-store manifest (`epoch + 1`), never a local
  decision. A disconnected writer cannot commit because its publish CAS fails.
- A promoted writer starts from the newest follower generation whose manifest
  chain was verified, and publishes a baseline snapshot before accepting
  writes. A writer takeover without a follower starts from the newest verified
  object-store snapshot plus its segment tail and follows the same baseline
  rule.
- Failover is explicit until quorum/liveness is well understood. Automatic
  promotion must be opt-in per cell.

## Stages

1. **Manual promotion - implemented**
   - `of-sql promote --config follower.toml` verifies the local generation,
     CASes the manifest epoch, publishes it as the new epoch's baseline
     snapshot, and adopts it as the local writer image.
   - The promote process releases the new lease; start `of-sql serve` with the
     same `[persistence]` and `dbRoot` (`--writer-db-root`) to serve.
   - A crash between CAS and adoption is resumable: the manifest carries the
     generation sha256, so a rerun only completes the local adoption.
   - Fencing test: old writer's next commit fails; new writer accepts.
   - Tests: `of-sql/tests/follower_tests.rs` (`promote_*`).
2. **Provider routing - implemented**
   - The signed D1 binding carries `epoch` and an optional `writerAddr`.
     The provider uses `writerAddr` for the writer attempt and falls back to
     `[ofSql].addr` when absent; replicas keep the existing bounded fallback.
   - The promoted epoch and address must be published together (one signed
     desired revision) after the new writer is serving.
   - The manifest CAS remains the writer authority: an old writer process is
     fenced on its next commit, and the signed epoch is a routing/dedup hint
     (a restarted writer may advance the epoch before desired is republished).
3. **Automatic failover - implemented (opt-in)**
   - `[d1sql].auto_failover` entries give the cell a writer health probe, the
     follower promote endpoint and the new writer address.
   - After `failure_threshold` consecutive failed probes the cell calls the
     follower promote endpoint (lease-aware manifest CAS), then reports
     `epoch/lsn/writerAddr` to the control plane's `/of/d1-writer` route,
     which republishes the signed desired document.
   - `cooldown_secs` bounds retries; a failed promotion never reports and never
     blocks on a hung endpoint.
4. **Object-store writer takeover - implemented**
   - `of-sql takeover --config writer.toml --database <id> --expect-epoch N`
     needs no follower. It downloads the newest manifest snapshot and segment
     tail from `[persistence]`, verifies object hashes, chain continuity and
     SQLite integrity, publishes that image as the epoch `N+1` baseline, CASes
     the manifest and adopts it as the local writer image.
   - The takeover fails closed if the manifest epoch is not `N` (or the exact
     unfinished `N` to `N+1` promotion shape used by crash resume). If a
     concurrent commit moves the object-store head while the image is being
     rebuilt, the final CAS fails instead of rolling acknowledged state back.
     A stale `--expect-epoch` is refused before any object-store or local
     writer change.
   - Baseline-only databases are included: a newly created database at lsn 0
     and a pre-persistence local image adopted as the lsn 0 snapshot both
     rebuild without inventing a commit. The first write after takeover then
     starts at lsn 1 under the serving writer's epoch.
   - Like promotion, a crash between the manifest CAS and local adoption is
     resumable: rerun the same command with the same writer holder and the
     manifest's promotion marker lets it finish adoption without taking
     another epoch. A retry on a different holder fails as a manifest change
     instead of adopting a lease it does not own.
   - The offline command takes the same writer flock as `of-sql serve` and
     refuses to replace an image a local writer still has open. After adoption
     it releases the new lease, like promotion, so a separate `of-sql serve`
     process can claim it.
   - The writer service exposes the same operation as authenticated
     `POST /internal/dbs/{id}/takeover` plus a polling status route. A cell
     `TAKEOVER` D1 op starts that job on its local of-sql endpoint, waits for
     completion and returns `epoch/lsn`; the control plane can then publish
     that epoch with `writerAddr`, as it does after promotion. The op payload
     is `{"expectedEpoch": N, "writerAddr": "http(s)://...", "reason": "..."}`;
     `writerAddr` and `reason` are optional control-plane metadata, and only
     `expectedEpoch` is forwarded to of-sql. If of-sql restarts mid-job, its
     in-memory job id is gone; the cell fails the op promptly instead of
     polling forever, and retrying the op uses the same manifest resume rule.
     Cell outcomes are counted by `of_cell_d1_takeover_total{outcome=...}`.
     Rebuilds use a dedicated small concurrency limit rather than the general
     writer-request permits, and the status route evicts only the oldest
     terminal results when its bounded job table fills. Before replacing a
     live local image the endpoint drains in-flight writers, closes the file,
     and takes the writer lock; the old lease is not released until the new
     image is ready for its promotion CAS, so an early failure leaves the
     existing database able to serve again.
   - Desired-state ACK capabilities tell the control plane where takeover is
     safe to dispatch. The cell probes the signed of-sql
     `GET /internal/d1/capabilities` route and reports `d1Takeover: true` only
     when that generation serves the takeover endpoint with a D1 object-store
     persister; absent or false means the control plane must not send
     `TAKEOVER` to the cell. The same probe reports optional `d1Store`, a
     sha256 fingerprint of the writer's normalized S3 persistence endpoint,
     bucket and prefix. Two cells with the same fingerprint share the D1
     object-store location, while a different bucket or prefix is a different
     store. `fs` and local-only persistence omit `d1Store`, and the hash never
     exposes endpoints, bucket names or credentials.
   - RPO: because every acknowledged writer commit is uploaded before the
     writer acknowledges it, takeover from the object-store head preserves all
     acknowledged writes. Only writes that were in flight and never
     acknowledged can be absent (assuming the configured object store preserves
     committed objects). This is stronger than asynchronous-follower failover,
     where acknowledged writes not yet pulled by the follower can be lost.

## Non-goals

Strongly consistent multi-replica D1, read-your-writes across replicas, and
zero-RPO follower promotion. The current follower is asynchronous; the
object-store takeover path is the no-follower recovery path described above.

## Tests

- Promotion CAS vs stale writer (`of-sql/tests/follower_tests.rs`).
- Crash between CAS and baseline publish (resume idempotently).
- Stale follower refused.
- Provider writer-address override and replica fallback
  (`of-provider/src/d1.rs` unit tests).
- Stale writer epoch rejected at the wire (`of-sql/src/wire.rs`).
- Object-store takeover without a follower, snapshot+tail reconstruction,
  stale expected epoch refusal, CAS/adoption resume and restart fencing
  (`of-sql/tests/takeover_tests.rs`).
