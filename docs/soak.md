# Soak and scale growth harness

CI proves correctness on small, short runs. The failure class behind
issues #393-#401 is different: resources that grow with time, traffic or
tenant count (ledger rows, object-store objects, metrics series, map
entries, on-disk files) or costs that scale with N (tenants, queues,
keys). Those regressions pass every per-PR gate and surface only after
days of uptime or at customer scale.

This harness is the regression guard for that class. It runs a set of
`#[ignore]`d growth tests that drive each subsystem at soak scale and
assert that the resource it owns stays within a stated bound, samples
those observations, and fails when a bound is crossed. It is a first
slice: per-crate growth tests plus a nightly runner. A full-stack
standalone soak (hundreds of tenants, hours of synthetic traffic,
restart churn, RSS sampling) remains future work; see "Not covered
yet" below.

## Running it

```sh
# Local entry points (same harness, three spellings):
cargo xtask soak
scripts/soak.sh
scripts/soak.sh --quick            # small ops, fast end-to-end smoke
scripts/soak.sh --ops 20000        # explicit OF_SOAK_OPS override
node scripts/soak/run.mjs --help   # the Node driver behind scripts/soak.sh
```

`cargo xtask soak` forwards to `scripts/soak.sh` (the `xtask` crate is a
thin locator for the repo root). The driver runs:

```sh
cargo test --locked -p of-metrics -p of-sql -p of-provider -p of-host \
  growth_soak -- --ignored --nocapture
```

with `OF_SOAK_OPS` set from `--ops` (or `250` in quick mode), then
parses the `OF_SOAK_SAMPLE` lines the tests print and checks every
sample against its bound. Each growth test reads `OF_SOAK_OPS` itself
and clamps it to a meaningful minimum, so quick mode still exercises
each invariant (for example the metrics test always churns past the
series cap) while staying fast.

Outputs land in the `--out` directory (default `soak-results/`):

- `cargo-test.log` - full cargo output, including every sample line.
- `results.json` - machine-readable samples, violations, per-test
  outcomes and timing.
- `report.md` - the same as a Markdown table.

Exit code is non-zero when cargo fails, when any sample crosses its
bound, when a nominally constant series grows across rounds by more
than its stated slack, when a required metric produced no sample, or
when a sample line is malformed.

Sample schema (one JSON object per line):

```json
{"metric":"of_sql_persist_segment_objects","value":17,"max":24,"round":2,"constant":true,"max_growth":8}
```

`max` is the per-observation hard bound. `constant:true` additionally
asserts the last round does not exceed the first round plus
`max_growth`. Samples without `max` are recorded in the artifact but
not gated; they exist so a growing family stays visible before its
bound is tightened.

## What is asserted

| Area | Growth test | Bound asserted | Issue |
| --- | --- | --- | --- |
| Metrics cardinality | `of-metrics` churns 20k distinct worker ids through a counter, a gauge and a histogram, twice | Series per family stop at the per-metric cap plus the single folded `_overflow` series; second pass grows nothing | #397 |
| D1 dedup ledger | `of-sql` runs a long read-only deduped stream, then drains a seeded expired backlog with committing writes | Read-only batches add no ledger rows and move no commit position; expired rows drain to zero, leaving exactly the fresh writes | #393 |
| Object store + segment chain | `of-sql` commits at soak scale with checkpointing across four lease-takeover restarts (each restore runs orphan GC) | Segment objects, snapshot objects and chain length stay within the retained window after every restart, independent of total commits | #394, #395 |
| KV filesystem churn | `of-provider` puts, overwrites and deletes the same key set for several rounds | On-disk entry-file count returns to baseline (zero) after every delete round; overwrites never add files | #399 (churn part) |
| Relaunch spread + failure window | `of-host` simulates many tenants failing together and a long failure stream | First-retry delays stay in `[base, base+1000ms)` and spread across most of that range; the rolling failure window never holds more events than fit in its span and drains to zero | #401 (composition), #400 (window part) |

Two families are sampled but deliberately not yet bounded, because
their retention tightening belongs to the underlying issues, not to
this harness:

- Time Travel timeline chunk objects (`of_sql_persist_timeline_chunks`,
  `of_sql_persist_total_objects` in the persistence test): appended per
  flush and not yet GC'd by retention window. The sample series makes
  the growth visible in every nightly artifact.
- Expired KV entry files (`of_provider_kv_expired_files_on_disk`): reads
  and lists already treat expired entries as absent, but their files
  are only reclaimed by an explicit delete today;
  `of_provider_kv_live_rows_after_expiry` asserts the live view is
  bounded while the file count is reported.

## Nightly workflow

`.github/workflows/soak.yml` runs full scale nightly (03:17 UTC),
on manual dispatch (mode and ops inputs), and in quick mode on pull
requests that touch the harness itself -- the same pattern as
`runtime-bench.yml`. It is not part of `ci.yml` and not a required
check: a red nightly means a growth bound regressed and should be
triaged like a production-risk signal, but it does not block merges.
The `soak-results/` directory is uploaded as a 30-day artifact
(`cargo-test.log`, `results.json`, `report.md`), so the sample time
series behind a failure is available without rerunning anything.

The pure sample/bound logic is unit tested in
`scripts/test/soak.test.mjs`, which also runs in the regular Node CI
job via `npm run test:pin`.

## Not covered yet

Deliberate follow-ups, in suggested order:

1. Full-stack standalone soak: configurable tenant/D1/queue/KV counts,
   mixed synthetic load for 1-2 hours, periodic restarts, and sampling
   of RSS, object counts per database prefix, `/metrics` series per
   family, idle commit rate and tick latency against the live stack
   (fs and S3/MinIO persistence). This covers converges-vs-tenant-count
   (#396), zero-traffic commits (#398) and RSS/map growth after churn
   (#400) at system level, which per-crate tests cannot see.
2. Tighten the two sampled-but-unbounded families above (timeline
   chunks, expired KV files) into asserted bounds once their retention
   fixes land.
3. Queue-specific growth: idle queues and queue-table sizes under
   send/consume churn in `of-sql`.
4. Relaunch spread against the supervisor's real jitter source (the
   per-crate test guards the backoff composition with a deterministic
   jitter stand-in, not the entropy source).
