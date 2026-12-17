# Container runtime performance: runsc vs runc

Standalone containers run under gVisor (`runsc`) by default. `runc` is only
allowed as an explicit single-owner opt-in. This page documents the benchmark
harness that puts numbers behind that trade-off, how to reproduce it, and how
to read the report.

The harness is `scripts/bench/runtime-compare.sh`. It runs the same workloads
under both runtimes on the same host, interleaves the runtimes between
repetitions, and writes JSON observations plus a Markdown comparison report.
It does not change any defaults; the single-owner trust-tier decision is
separate (becoolme/openflare-control#550).

## What the harness measures

Every measured container is created through Docker with the security shape
from `of-container-agent/src/standalone/create.rs`:

- the standalone capability allowlist (`CHOWN`, `DAC_OVERRIDE`, `FOWNER`,
  `SETUID`, `SETGID`, `KILL`, `NET_BIND_SERVICE`) with `CapDrop=ALL`;
- `no-new-privileges`;
- 1 CPU, 1 GiB memory with swap disabled, 1024 PIDs, `nofile=65536`;
- json-file logs with the runner's 10 MiB x 3 rotation;
- no restart policy.

Only the runtime name changes between the two legs. The load generator runs in
a separate `runc` container so its overhead does not move with the server
runtime.

| Workload | Container | Driver | Reported metrics |
| --- | --- | --- | --- |
| PostgreSQL TPC-B-like | `postgres:16-alpine` | `pgbench` | TPS, latency p50/p95/p99 |
| PostgreSQL select-only | `postgres:16-alpine` | `pgbench -S` | TPS, latency p50/p95/p99 |
| HTTP | `nginx:1.27-alpine` static page | `fortio` | requests/s, p99 latency |
| HTTP without keep-alive | `nginx:1.27-alpine` static page | `fortio -keepalive=false` | requests/s, p99 latency |
| Disk I/O | `xridge/fio` | `fio` | direct 4k random read/write IOPS and 1M sequential write MiB/s, fsync on and off, named volume and container rootfs |
| Startup | `nginx:1.27-alpine` | harness TCP probe | milliseconds from `docker create` to first successful connect |
| Memory | idle `nginx:1.27-alpine` | cgroup v2 RSS sampling | host RSS attributable to one idle container |
| Compatibility | static io_uring probe | probe binary | syscall result under each runtime |

The PostgreSQL latency percentiles come from `pgbench --log` transaction
records, not from a dashboard. HTTP and fio numbers come from the load
generator's own JSON output. Startup includes the harness's Docker CLI
overhead, which is the same on both legs.

fio uses direct I/O and invalidates the file cache between runs. Even so,
gVisor can satisfy reads and fsync-off writes from its Sentry cache, and its
container rootfs is served by the sandbox filesystem rather than the host
disk. Those rows are cache-sensitive. The named-volume fsync-on write rows are
the host-disk comparison; do not read the random-read or rootfs ratio as a raw
device benchmark.

The io_uring probe runs twice per runtime: once with the runner's exact
security shape and once with `seccomp=unconfined`. The second run separates a
runtime limitation from the default Docker seccomp policy, which also blocks
`io_uring_setup`. The report records `works`, `unsupported` (typically `ENOSYS`
under gVisor), `blocked` (`EPERM`, usually seccomp) or `failed`.

## Requirements

- Linux. `runsc` does not run on macOS or Windows, and the memory workload
  reads cgroup v2.
- Docker with both `runc` and `runsc` registered. Production registers gVisor
  with host networking, and the harness expects the same:
  `sudo runsc install -- --network=host` followed by a Docker restart.
- Node.js 24 or newer.
- `nproc`, `fio`, `pgbench` and the other tools stay inside the pinned
  containers; only Docker and Node are host dependencies.

Hosted CI runners have no usable KVM by default, so the workflow explicitly
installs `runsc` with `--platform=systrap`. Numbers from that environment are a
systrap baseline, not a KVM comparison. Some runners expose `/dev/kvm`; the
report records whether the device exists, but a present device does not mean
KVM was used. For KVM numbers, use a bare-metal or nested-virtualization host
with a usable `/dev/kvm`, install `runsc` with `--platform=kvm`:

```sh
sudo runsc install -- --network=host --platform=kvm
sudo systemctl restart docker
export RUNSC_PLATFORM=kvm
```

## Running the harness

Quick mode uses tiny durations and is the CI smoke test:

```sh
scripts/bench/runtime-compare.sh --quick
```

Full mode is the default and takes roughly 15 to 25 minutes on a 4-vCPU host:

```sh
scripts/bench/runtime-compare.sh
```

The default report directory is `bench-results/`:

```
bench-results/
  results.json   raw observations plus environment metadata
  summary.json   medians, percentiles, ratios and failures
  report.md      the human-readable comparison
```

Useful knobs:

```sh
scripts/bench/runtime-compare.sh --repetitions 5 --pg-duration 20 \
  --http-connections 64 --fio-size 512M
scripts/bench/runtime-compare.sh --workloads http,startup --quick
scripts/bench/runtime-compare.sh --runtimes runsc,runc --out /var/tmp/bench
```

The candidate runtime is always listed first; the ratio is
`candidate / baseline`. `--runtimes` accepts one runtime for a smoke run, in
which case the ratio column is empty.

Every repetition alternates the runtime order (`runsc` then `runc`, then
`runc` then `runsc`). Each workload creates fresh containers, volumes and
networks, and the harness removes them on exit, including on `SIGINT` and
`SIGTERM`. The io_uring probe image is built locally and removed afterwards
unless `--keep-probe-image` is passed. Public images stay in the Docker cache.

## Reading the report

`report.md` starts with an environment table: kernel, CPU model and count,
memory, Docker version, storage driver and backing filesystem, `runsc`
version, declared gVisor platform and whether `/dev/kvm` is present. It never
records a hostname, username or host path.

The results table shows, per workload and metric:

- the baseline and candidate medians (p50 / p95 for distribution metrics such
  as startup);
- `candidate / baseline` and the percentage change;
- whether higher or lower is better;
- how many candidate samples succeeded and failed.

A ratio below 1 means the candidate reported less of the metric. That is better
for throughput and worse for latency, startup time and memory. Failed runs are
listed separately and excluded from the medians. The harness exits non-zero
when a requested runtime has no successful sample for a workload, so a broken
sandbox shows up as a failure rather than as a missing table row.

Use medians and percentiles, not single runs. Hosted-runner timings are noisy;
quick mode is for detecting harness rot, not for making a defaults decision.
Use full mode on a quiet host, with several repetitions, before drawing
conclusions.

## CI

`.github/workflows/runtime-bench.yml` installs a pinned gVisor release,
registers `runsc` with `--network=host --platform=systrap`, runs the quick
harness, and uploads `bench-results/` as an artifact. It runs on manual
dispatch and only on pull requests that touch the harness, its parser test or
the workflow itself. It is not a required check and does not run on every pull
request.

## Results from CI

The first run is a **quick-mode** benchmark on a GitHub-hosted
`ubuntu-24.04` runner (Azure), with 4 vCPU of an AMD EPYC 7763, 15.9 GiB RAM,
Docker 28.0.4, overlay2 on extfs, and gVisor `release-20261207.1` installed
with `--platform=systrap`. The same host and images ran both legs. Hosted
runners are noisy and quick mode is short, so use these numbers to sanity
check the harness and the shape of the gap, not to set a default.

### Throughput and latency

| Workload | Metric | runc | runsc | runsc / runc |
| --- | --- | --- | --- | --- |
| PostgreSQL pgbench TPC-B | TPS | 1132 | 375.3 | 0.332 |
| PostgreSQL pgbench TPC-B | latency p50 / p95 / p99 (ms) | 2.931 / 4.932 / 19.16 | 6.319 / 45.81 / 48.26 | 2.156 / 9.288 / 2.519 |
| PostgreSQL pgbench select-only | TPS | 6050 | 1936 | 0.320 |
| PostgreSQL pgbench select-only | latency p50 / p95 / p99 (ms) | 0.434 / 0.865 / 1.348 | 1.134 / 1.695 / 44.95 | 2.613 / 1.960 / 33.349 |
| HTTP, keep-alive | requests/s | 13290 | 2267 | 0.171 |
| HTTP, keep-alive | p99 latency (ms) | 46.52 | 63.64 | 1.368 |
| HTTP, connection close | requests/s | 5298 | 1280 | 0.242 |
| HTTP, connection close | p99 latency (ms) | 43.32 | 62.95 | 1.453 |
| nginx startup to first TCP connect | p50 / p95 (ms) | 177.1 / 188.0 | 290.4 / 300.6 | 1.640 |
| Idle nginx | host RSS (MiB) | 15.84 | 77.38 | 4.886 |

The PostgreSQL tail is the largest latency gap: TPC-B p95 is 45.8 ms under
runsc against 4.9 ms under runc, and select-only p99 is 45.0 ms against
1.3 ms. Median TPS is roughly a third of runc, and the HTTP keep-alive case
is about a sixth. Startup is around 1.6x and one idle sandbox holds about
61 MiB more RSS than one idle container.

### Disk I/O, selected rows

| fio test | runc | runsc | runsc / runc |
| --- | --- | --- | --- |
| 4k random read, volume | 7109 IOPS | 67949 IOPS | 9.558 |
| 4k random write, volume | 12435 IOPS | 58760 IOPS | 4.726 |
| 1M sequential write, volume | 508.4 MiB/s | 6900 MiB/s | 13.572 |
| 4k random write, fsync on, volume | 4822 IOPS | 3663 IOPS | 0.760 |
| 1M sequential write, fsync on, volume | 491.5 MiB/s | 484.8 MiB/s | 0.986 |
| 1M sequential write, fsync on, rootfs | 495.6 MiB/s | 6457 MiB/s | 13.029 |

Only the fsync-on named-volume rows reach the host disk in a comparable way;
the others are answering from the gVisor Sentry cache or its sandbox-backed
rootfs. On the disk path, large sequential writes are effectively at parity
and random writes with fsync are somewhat slower. The complete 24-row fio
table and the raw observations are in the workflow artifact.

### Compatibility

With the runner's default Docker seccomp profile, `io_uring_setup` returns
`EPERM` under both runtimes. With `seccomp=unconfined`, runc succeeds and
runsc returns `ENOSYS` ("Function not implemented"). Images that require
io_uring cannot run under runsc with the current gVisor release and this
container shape.

The complete report for this run is uploaded as the
`runtime-bench-<run id>` artifact by `.github/workflows/runtime-bench.yml`.


## Known limits

- Hosted runners are shared virtual machines. CPU frequency scaling, noisy
  neighbours and the virtualized disk make absolute numbers environment
  specific; compare the ratio, not the absolute values, with another host.
- Quick mode uses 1-second fio runs and 2-3 second database and HTTP runs. It
  is intentionally too short for a decision.
- The memory workload sums `VmRSS` of processes in the container's cgroup. For
  `runsc` that includes the sandbox processes in that cgroup; it excludes page
  cache, which is the point. If cgroup v2 is unavailable the harness falls back
  to `docker stats` and that is an approximation.
- Disk I/O under gVisor is cache-sensitive. Direct I/O and cache invalidation
  reduce the effect, but the Sentry can still answer reads and fsync-off writes
  from its own cache. Compare the fsync-on write rows when the question is the
  raw disk path.
- Disk quota enforcement under gVisor (`StorageOpt.size` on an XFS pquota
  backing store) is not part of this harness. It can be added as a follow-up
  step.
- The harness does not test multi-tenant isolation, the trusted network
  interceptor sidecar, or image pull time. Those have separate acceptance
  gates.
