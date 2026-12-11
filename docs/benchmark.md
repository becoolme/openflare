# Platform benchmark: workerd, OpenFlare and Miniflare

OpenFlare claims that it runs the real `workerd` runtime with platform
services around it. This page records the reproducible harness that puts
numbers behind that claim, and the caveats that keep the numbers honest.

The benchmark runs every target on one machine over loopback. It is a
runtime and ingress comparison, not a capacity plan and not a Cloudflare
network comparison. The same worker source is used everywhere:

- `GET /plain` returns a fixed 19-byte text body and touches no binding.
- `GET /kv` does one KV read on the request path.
- `GET /d1` does one indexed D1 read on the request path.
- `GET /seed` creates the KV value and the single D1 row once before the
  measured load starts. The measured paths never write.

## Scenarios

| Scenario | Target | What changes |
| --- | --- | --- |
| Raw runtime | `workerd` with a minimal fetch handler | No platform process or ingress in front |
| OpenFlare plain | `of-host` ingress with one tenant | One `of dev` stack, catch-all ingress, one workerd child |
| OpenFlare binding | Same stack with a KV or D1 binding | Adds the facade and provider/`of-sql` call on the request path |
| Local simulator | Miniflare with the same worker and bindings | A different workerd build and local simulator |
| External | Optional user-supplied URL | Not run by CI; recorded only when a deployment is passed |

## Metrics

For each scenario the harness records:

- requests per second (completed requests divided by measured wall time);
- p50, p95 and p99 request latency, plus the mean;
- errors from failed requests and non-200 responses;
- the median and peak RSS of the workerd process tree, and of the whole
  launcher tree for raw workerd and OpenFlare;
- cold start: time from starting the target to its first HTTP 200;
- binding hop cost: the same-run p50 difference between a binding scenario
  and `/plain` on the same target.

The load generator is a Node.js HTTP/1.1 client with keep-alive and a fixed
number of concurrent connections. Each repetition reports its own
percentiles; the published aggregate is the median of the per-repetition
percentiles. The harness records the connection count, payload size, sample
duration, runtime versions and workerd pin in the results JSON.

## Reproduce

Fetch the pinned workerd and build the source binaries once:

```sh
scripts/fetch-workerd.sh --out .ci/workerd
cargo build --locked --release -p of-local -p of-host -p of-provider -p of-sql --bins
pnpm install --frozen-lockfile
```

Run a short smoke benchmark (raw workerd, OpenFlare and Miniflare):

```sh
scripts/bench/platform-bench.sh --quick --out bench-results/platform
```

Run the full default (5 s per sample, 3 repetitions, 32 connections):

```sh
scripts/bench/platform-bench.sh --out bench-results/platform
```

Publish a validated run to the site JSON and this document:

```sh
scripts/bench/platform-bench.sh --quick \
  --out bench-results/platform \
  --publish-site site/src/data/benchmark.json \
  --update-docs docs/benchmark.md
```

Useful knobs are `--duration`, `--warmup`, `--connections`,
`--repetitions`, `--scenarios plain,kv,d1` and
`--targets workerd,openflare,miniflare`. Pass `--workerd PATH` and
`--of PATH` when the binaries are not in the default locations. A deployed
worker can be appended with `--cloudflare-url URL --cloudflare-region NAME`;
that row is labelled as user-supplied and is not produced by CI.

The harness writes `results.json` and `report.md` under the output
directory. Publishing refuses an empty or incomplete run, so a failed
benchmark cannot replace the checked-in numbers with dashes.

## Recorded run

<!-- BEGIN GENERATED BENCHMARK -->

Generated: 2026-12-11T05:55:23.646Z

Config: 32 connections, 5.0 s per sample, 1.0 s warm-up, 3 repetition(s), 19 byte response.

### Environment

| Item | Value |
| --- | --- |
| Operating system | darwin 24.6.0 |
| CPU | Apple M4 Pro (14 logical cores) |
| Memory | 24576 MiB |
| Node.js | v24.22.1 |
| Git commit | 107db053 |
| workerd | 2026-11-23 (sha256 810c747347ec..., pin match) |

### Throughput and latency

#### Plain fetch

| Target | Runtime | Requests/s | p50 ms | p95 ms | p99 ms | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| raw workerd | workerd 2026-11-23 | 9628.9 | 2.448 | 6.791 | 17.909 | 0 |
| OpenFlare ingress (one tenant) | of 0.1.0 | 3519.0 | 6.488 | 17.588 | 68.012 | 0 |
| Miniflare (local) | miniflare 5.20261207.1 / workerd 1.20261207.1 | 7693.9 | 3.344 | 6.060 | 22.602 | 0 |

#### KV read on the request path

| Target | Runtime | Requests/s | p50 ms | p95 ms | p99 ms | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| OpenFlare ingress (one tenant) | of 0.1.0 | 1745.6 | 13.809 | 36.353 | 98.774 | 0 |
| Miniflare (local) | miniflare 5.20261207.1 / workerd 1.20261207.1 | 446.1 | 40.905 | 226.235 | 337.526 | 0 |

#### D1 read on the request path

| Target | Runtime | Requests/s | p50 ms | p95 ms | p99 ms | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| OpenFlare ingress (one tenant) | of 0.1.0 | 1066.0 | 23.344 | 75.336 | 157.412 | 0 |
| Miniflare (local) | miniflare 5.20261207.1 / workerd 1.20261207.1 | 374.6 | 51.123 | 280.523 | 624.616 | 0 |

### Cold start and memory

| Target | Runtime | Spawn to first 200 ms | workerd RSS p50 / peak MiB | Process-tree RSS p50 MiB |
| --- | --- | ---: | ---: | ---: |
| raw workerd | workerd 2026-11-23 | 437.4 | 159.4 / 166.2 | 159.4 |
| OpenFlare ingress (one tenant) | of 0.1.0 | 8809.3 | 264.3 / 306.3 | 318.8 |
| Miniflare (local) | miniflare 5.20261207.1 / workerd 1.20261207.1 | 399.4 | 292.3 / 328.7 | - |

### Binding hop cost

| Target | Binding | Added p50 ms | Added p95 ms | Throughput vs plain |
| --- | --- | ---: | ---: | ---: |
| OpenFlare ingress (one tenant) | KV | 7.321 | 18.765 | 0.496 |
| OpenFlare ingress (one tenant) | D1 | 16.857 | 57.748 | 0.303 |
| Miniflare (local) | KV | 37.561 | 220.175 | 0.058 |
| Miniflare (local) | D1 | 47.779 | 274.463 | 0.049 |

### Caveats

- All targets run on one machine over loopback; the load generator shares the CPU with every server.
- Responses are a 19-byte text body over keep-alive HTTP/1.1. This is not a static-asset, TLS, streaming or large-payload benchmark.
- There is no global edge, anycast, volumetric DDoS absorption or multi-region failover in this measurement.
- OpenFlare and Miniflare are single-host local processes here. A Cloudflare row, when present, comes from a user-supplied deployment and is not produced by CI.
- Scale-to-zero wake latency is not measured. Recorded cold start is the time from starting the target process to its first HTTP 200 response.
- Miniflare bundles its own workerd build, which can differ from the pin used by the raw and OpenFlare targets. Runtime versions are recorded per target.
- Each repetition reports its own percentiles; the aggregate shown is the median of those per-repetition percentiles.
- Numbers are environment-specific. Compare targets from the same run and treat this as a runtime sanity check, not a capacity plan.

<!-- END GENERATED BENCHMARK -->

## What this does not measure

- **No global edge.** Cloudflare runs at the edge in many regions; this
  harness runs on one machine. Latency from a real user includes network
  distance that no local number shows.
- **No Cloudflare network features.** Anycast, DDoS absorption, edge cache
  tiers, regional failover and per-request billing are outside the harness.
- **No large or streaming responses.** The measured body is 19 bytes over
  keep-alive HTTP/1.1. Static assets, TLS, compression, uploads and
  WebSockets have different bottlenecks.
- **No scale-to-zero wake.** Recorded cold start is process start to first
  response. Scale-to-zero wake latency is a separate path and is not
  measured here.
- **No multi-tenant contention.** One tenant is deployed. Per-tenant
  isolation and cross-tenant scheduling pressure are separate tests.
- **Shared host.** The load generator, the targets and any CI neighbour share
  the same CPU. Use the ratios from one run, not absolute numbers from
  different machines.
- **Miniflare is not a production platform.** It is a development simulator
  included for a local comparison. It bundles its own workerd build, which
  can differ from the pin used by the raw and OpenFlare targets; both
  versions are recorded.
- **Cloudflare is optional.** A Cloudflare row is a user-supplied deployment,
  not a controlled CI measurement. Do not read it as an OpenFlare versus
  Cloudflare verdict.

## CI

`.github/workflows/platform-bench.yml` runs the harness on a weekly schedule
and on manual dispatch. It builds the source binaries, fetches the pinned
workerd, runs a quick benchmark on the GitHub-hosted runner, and uploads
`bench-results/platform/` as an artifact. It is not a required check and
does not run on every pull request; a benchmark is not a merge gate.

The checked-in `site/src/data/benchmark.json` and the generated section above
come from a recorded run of the same command. The website renders the JSON
directly, so the comparison page cannot drift from the method on this page.
