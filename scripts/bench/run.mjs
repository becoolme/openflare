#!/usr/bin/env node
// Reproducible runsc-vs-runc benchmark harness for standalone containers.
//
// The shell entry point is scripts/bench/runtime-compare.sh; this module does
// the work: it creates containers with the same HostConfig security shape the
// standalone runner uses (see of-container-agent/src/standalone/create.rs),
// interleaves the two runtimes per repetition, and writes raw observations.
// scripts/bench/report.mjs turns those observations into report.md and
// summary.json.
//
// Linux only: runsc is a Linux runtime, and the memory workload reads cgroup
// RSS from /sys/fs/cgroup. The harness never reads or reports hostnames,
// usernames or host paths.

import { execFile } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import { dirname, join } from "node:path";
import { performance } from "node:perf_hooks";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { median, percentile, writeReport } from "./report.mjs";

const execFileAsync = promisify(execFile);
const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));

// Digest-pinned images. The index digest is used for multi-arch images; the
// single-manifest images are linux/amd64, which is what the CI runner uses.
const IMAGES = {
  postgres:
    "postgres:16-alpine@sha256:a0aa83bb6b608d6d3471e79745b6be0fd25f09d1ae6a2ad87bb4b0074816ffbf",
  nginx:
    "nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10",
  fortio:
    "fortio/fortio:1.77.0@sha256:516a4d9369652532ce85c1a7bb7893478fb8deb8f984df01d0a7cd7bcc3afeec",
  fio: "xridge/fio:3.13@sha256:4a244dda3f95682895bf6508cfb83841694c45aa1534f407bee83ad6069029bd",
};

// Exactly STANDALONE_CAP_ADD from of-container-agent/src/policy/standalone.rs.
const CAP_ADD = [
  "CHOWN",
  "DAC_OVERRIDE",
  "FOWNER",
  "SETUID",
  "SETGID",
  "KILL",
  "NET_BIND_SERVICE",
];

const MEMORY_LIMIT = "1g";
const CPU_LIMIT = "1";
const PIDS_LIMIT = "1024";
const NOFILE = "65536:65536";

const METRICS = {
  "pgbench-tpcb": [
    { metric: "tps", unit: "tps", direction: "higher" },
    { metric: "latency_p50_ms", unit: "ms", direction: "lower" },
    { metric: "latency_p95_ms", unit: "ms", direction: "lower" },
    { metric: "latency_p99_ms", unit: "ms", direction: "lower" },
  ],
  "pgbench-select": [
    { metric: "tps", unit: "tps", direction: "higher" },
    { metric: "latency_p50_ms", unit: "ms", direction: "lower" },
    { metric: "latency_p95_ms", unit: "ms", direction: "lower" },
    { metric: "latency_p99_ms", unit: "ms", direction: "lower" },
  ],
  "http-keepalive": [
    { metric: "requests_per_second", unit: "req/s", direction: "higher" },
    { metric: "latency_p99_ms", unit: "ms", direction: "lower" },
  ],
  "http-close": [
    { metric: "requests_per_second", unit: "req/s", direction: "higher" },
    { metric: "latency_p99_ms", unit: "ms", direction: "lower" },
  ],
  "startup-nginx": [
    { metric: "ready_ms", unit: "ms", direction: "lower", distribution: true },
  ],
  "memory-idle-nginx": [{ metric: "rss_mib", unit: "MiB", direction: "lower" }],
};

for (const target of ["volume", "rootfs"]) {
  for (const fsync of [0, 1]) {
    for (const rw of ["randread", "randwrite"]) {
      METRICS[`fio-${rw}-fsync${fsync}-${target}`] = [
        { metric: "iops", unit: "IOPS", direction: "higher" },
      ];
    }
    METRICS[`fio-write-fsync${fsync}-${target}`] = [
      { metric: "bandwidth_mib_s", unit: "MiB/s", direction: "higher" },
    ];
  }
}

function workloadLabel(workload) {
  const labels = {
    "pgbench-tpcb": "PostgreSQL pgbench TPC-B",
    "pgbench-select": "PostgreSQL pgbench select-only",
    "http-keepalive": "HTTP static server with keep-alive",
    "http-close": "HTTP static server with connection close",
    "startup-nginx": "nginx startup to first TCP connect",
    "memory-idle-nginx": "Idle nginx host RSS",
  };
  if (labels[workload]) return labels[workload];
  const fio = /^fio-(randread|randwrite|write)-fsync([01])-(volume|rootfs)$/.exec(workload);
  if (fio) {
    const io = fio[1] === "write" ? "sequential 1M write" : `random 4k ${fio[1]}`;
    return `fio ${io}, fsync ${fio[2] === "1" ? "on" : "off"}, ${fio[3]}`;
  }
  return workload;
}

function parseArgs(argv) {
  const args = {
    quick: false,
    repetitions: 3,
    runtimes: ["runsc", "runc"],
    out: "bench-results",
    workloads: ["pgbench", "http", "fio", "startup", "memory", "compat"],
    keepProbeImage: false,
    pgScale: null,
    pgClients: null,
    pgThreads: null,
    pgDuration: null,
    httpDuration: null,
    httpConnections: null,
    fioDuration: null,
    fioSize: null,
    startupRuns: null,
    memorySettleMs: null,
    memorySamples: null,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    const next = () => {
      const value = argv[++index];
      if (value === undefined) throw new Error(`missing value for ${arg}`);
      return value;
    };
    switch (arg) {
      case "--quick":
        args.quick = true;
        break;
      case "--repetitions":
        args.repetitions = Number(next());
        break;
      case "--runtimes":
        args.runtimes = next()
          .split(",")
          .map((value) => value.trim())
          .filter(Boolean);
        break;
      case "--out":
        args.out = next();
        break;
      case "--workloads":
        args.workloads = next()
          .split(",")
          .map((value) => value.trim())
          .filter(Boolean);
        break;
      case "--keep-probe-image":
        args.keepProbeImage = true;
        break;
      case "--pg-scale":
        args.pgScale = Number(next());
        break;
      case "--pg-clients":
        args.pgClients = Number(next());
        break;
      case "--pg-threads":
        args.pgThreads = Number(next());
        break;
      case "--pg-duration":
        args.pgDuration = Number(next());
        break;
      case "--http-duration":
        args.httpDuration = Number(next());
        break;
      case "--http-connections":
        args.httpConnections = Number(next());
        break;
      case "--fio-duration":
        args.fioDuration = Number(next());
        break;
      case "--fio-size":
        args.fioSize = next();
        break;
      case "--startup-runs":
        args.startupRuns = Number(next());
        break;
      case "--memory-settle-ms":
        args.memorySettleMs = Number(next());
        break;
      case "--memory-samples":
        args.memorySamples = Number(next());
        break;
      case "--help":
      case "-h":
        args.help = true;
        break;
      default:
        throw new Error(`unknown argument: ${arg}`);
    }
  }
  if (args.help) return args;
  if (!Number.isInteger(args.repetitions) || args.repetitions < 1) {
    throw new Error("--repetitions must be a positive integer");
  }
  if (args.runtimes.length < 1 || args.runtimes.length > 2) {
    throw new Error("--runtimes must name one or two runtimes, candidate first");
  }
  if (new Set(args.runtimes).size !== args.runtimes.length) {
    throw new Error("--runtimes must not repeat a runtime");
  }
  const defaults = args.quick
    ? {
        pgScale: 3,
        pgClients: 4,
        pgThreads: 2,
        pgDuration: 3,
        httpDuration: 2,
        httpConnections: 16,
        fioDuration: 1,
        fioSize: "64M",
        startupRuns: 3,
        memorySettleMs: 1000,
        memorySamples: 3,
      }
    : {
        pgScale: 10,
        pgClients: 8,
        pgThreads: 2,
        pgDuration: 10,
        httpDuration: 5,
        httpConnections: 32,
        fioDuration: 5,
        fioSize: "256M",
        startupRuns: 10,
        memorySettleMs: 2000,
        memorySamples: 5,
      };
  for (const [key, value] of Object.entries(defaults)) {
    if (args[key] === null || args[key] === undefined) args[key] = value;
  }
  return args;
}

function usage() {
  return [
    "usage: scripts/bench/runtime-compare.sh [options]",
    "",
    "  --quick                     tiny durations for CI smoke coverage",
    "  --repetitions N             interleaved repetitions per workload (default 3)",
    "  --runtimes A,B              candidate,baseline runtime names (default runsc,runc)",
    "  --out DIR                   output directory (default bench-results)",
    "  --workloads LIST            pgbench,http,fio,startup,memory,compat or 'all'",
    "  --pg-scale N --pg-clients N --pg-threads N --pg-duration N",
    "  --http-duration N --http-connections N",
    "  --fio-duration N --fio-size SIZE",
    "  --startup-runs N --memory-settle-ms N --memory-samples N",
    "  --keep-probe-image          do not remove the locally built io_uring probe image",
    "",
    "The JSON observations are written to DIR/results.json; DIR/report.md and",
    "DIR/summary.json are derived from them.",
  ].join("\n");
}

const resources = {
  containers: new Set(),
  volumes: new Set(),
  networks: new Set(),
  images: new Set(),
};

let cleaningUp = false;
let keepProbeImage = false;

function sanitizeMessage(message) {
  let text = String(message ?? "").replaceAll(os.homedir(), "<home>");
  const username = os.userInfo().username;
  if (username && username.length > 1) text = text.replaceAll(username, "<user>");
  return (
    text
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean)
      .slice(-1)[0]
      ?.slice(0, 300) ?? ""
  );
}

async function cleanup() {
  if (cleaningUp) return;
  cleaningUp = true;
  for (const container of resources.containers) {
    await execFileAsync("docker", ["rm", "-f", container], { timeout: 60_000 }).catch(() => {});
  }
  for (const volume of resources.volumes) {
    await execFileAsync("docker", ["volume", "rm", "-f", volume], { timeout: 60_000 }).catch(
      () => {},
    );
  }
  for (const network of resources.networks) {
    await execFileAsync("docker", ["network", "rm", network], { timeout: 60_000 }).catch(() => {});
  }
  for (const image of resources.images) {
    if (keepProbeImage) continue;
    await execFileAsync("docker", ["rmi", "-f", image], { timeout: 120_000 }).catch(() => {});
  }
}

async function docker(args, options = {}) {
  const { timeout = 180_000, allowFailure = false } = options;
  try {
    const { stdout, stderr } = await execFileAsync("docker", args, {
      timeout,
      maxBuffer: 64 * 1024 * 1024,
      env: { ...process.env, LC_ALL: "C" },
    });
    return { stdout, stderr, code: 0 };
  } catch (error) {
    if (allowFailure) {
      return {
        stdout: error.stdout ?? "",
        stderr: error.stderr ?? "",
        code: typeof error.code === "number" ? error.code : 1,
      };
    }
    throw new Error(`docker ${args.slice(0, 2).join(" ")} failed: ${sanitizeMessage(error.stderr || error.message)}`);
  }
}

async function dockerOutput(args, options) {
  const result = await docker(args, options);
  return result.stdout.trim();
}

function commonContainerArgs({ runtime, name, network }) {
  return [
    "--name",
    name,
    "--label",
    "of.runtime-bench=1",
    "--runtime",
    runtime,
    "--network",
    network,
    "--cap-drop",
    "ALL",
    ...CAP_ADD.flatMap((capability) => ["--cap-add", capability]),
    "--security-opt",
    "no-new-privileges",
    "--memory",
    MEMORY_LIMIT,
    "--memory-swap",
    MEMORY_LIMIT,
    "--cpus",
    CPU_LIMIT,
    "--pids-limit",
    PIDS_LIMIT,
    "--ulimit",
    `nofile=${NOFILE}`,
    "--log-driver",
    "json-file",
    "--log-opt",
    "max-size=10m",
    "--log-opt",
    "max-file=3",
    "--restart",
    "no",
  ];
}

async function createContainer({
  runtime,
  name,
  network,
  image,
  command,
  env = {},
  mounts = [],
  entrypoint,
  extraSecurityOpts = [],
}) {
  const args = ["create", ...commonContainerArgs({ runtime, name, network })];
  for (const option of extraSecurityOpts) args.push("--security-opt", option);
  for (const [key, value] of Object.entries(env)) args.push("--env", `${key}=${value}`);
  for (const mount of mounts) {
    args.push("--volume", `${mount.source}:${mount.target}${mount.read_only ? ":ro" : ""}`);
  }
  if (entrypoint) args.push("--entrypoint", entrypoint);
  args.push(image, ...(command ?? []));
  resources.containers.add(name);
  await docker(args);
  return name;
}

async function runEphemeral({
  runtime,
  name,
  network,
  image,
  command,
  env = {},
  mounts = [],
  entrypoint,
  timeout = 180_000,
}) {
  const args = ["run", "--rm", ...commonContainerArgs({ runtime, name, network })];
  for (const [key, value] of Object.entries(env)) args.push("--env", `${key}=${value}`);
  for (const mount of mounts) {
    args.push("--volume", `${mount.source}:${mount.target}${mount.read_only ? ":ro" : ""}`);
  }
  if (entrypoint) args.push("--entrypoint", entrypoint);
  args.push(image, ...(command ?? []));
  return docker(args, { timeout });
}

async function createVolume(name) {
  resources.volumes.add(name);
  await docker(["volume", "create", name]);
  return name;
}

function containerIp(name) {
  return dockerOutput([
    "inspect",
    "--format",
    "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
    name,
  ]);
}

async function startContainer(name) {
  await docker(["start", name], { timeout: 120_000 });
}

async function connectOnce(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const socket = net.connect({ host, port });
    let settled = false;
    const done = (value) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(value);
    };
    socket.setTimeout(timeoutMs, () => done(false));
    socket.once("connect", () => done(true));
    socket.once("error", () => done(false));
  });
}

async function waitForTcp(host, port, timeoutMs) {
  const started = performance.now();
  while (performance.now() - started < timeoutMs) {
    if (await connectOnce(host, port, 250)) return;
    await sleep(5);
  }
  throw new Error(`TCP ${host}:${port} did not accept a connection within ${timeoutMs}ms`);
}

async function waitForExec(name, args, timeoutMs) {
  const started = performance.now();
  let last = "";
  while (performance.now() - started < timeoutMs) {
    const result = await docker(["exec", name, ...args], {
      allowFailure: true,
      timeout: 15_000,
    });
    if (result.code === 0) return;
    last = sanitizeMessage(result.stderr);
    await sleep(200);
  }
  throw new Error(`command in ${name} did not become ready: ${last}`);
}

function parsePgbenchTps(stdout) {
  const match = /tps = ([\d.]+)/.exec(stdout);
  if (!match) throw new Error("pgbench output has no tps line");
  return Number(match[1]);
}

function readPgbenchLatencies(directory, prefix) {
  const latencies = [];
  for (const file of readdirSync(directory)) {
    if (!file.startsWith(prefix)) continue;
    const text = readFileSync(join(directory, file), "utf8");
    for (const line of text.split("\n")) {
      if (!line.trim()) continue;
      const fields = line.trim().split(/\s+/);
      // pgbench log: client id, transaction number, latency (us), script id,
      // epoch seconds, epoch microseconds.
      const microseconds = Number(fields[2]);
      if (Number.isFinite(microseconds)) latencies.push(microseconds / 1000);
    }
  }
  return latencies;
}

class Recorder {
  constructor(runtimes, repetitions) {
    this.runtimes = runtimes;
    this.repetitions = repetitions;
    this.observations = [];
  }

  meta(workload, metric) {
    const entry = (METRICS[workload] ?? []).find((item) => item.metric === metric);
    if (!entry) throw new Error(`unknown metric ${workload}/${metric}`);
    return { ...entry, workload, workload_label: workloadLabel(workload) };
  }

  ok(workload, runtime, repetition, metric, value) {
    const meta = this.meta(workload, metric);
    this.observations.push({
      ...meta,
      runtime,
      repetition,
      status: "ok",
      value,
    });
  }

  failed(workload, runtime, repetition, error, metrics = null) {
    for (const item of metrics ?? METRICS[workload] ?? []) {
      this.observations.push({
        ...item,
        workload,
        workload_label: workloadLabel(workload),
        runtime,
        repetition,
        status: "failed",
        error: sanitizeMessage(error),
      });
    }
  }

  compatibility(probe, runtime, status, detail, exitCode) {
    this.observations.push({
      kind: "compatibility",
      probe,
      runtime,
      status,
      detail: detail ? sanitizeMessage(detail) : undefined,
      exit_code: exitCode,
    });
  }
}

function runtimeOrder(runtimes, repetition) {
  return repetition % 2 === 0 ? [...runtimes] : [...runtimes].reverse();
}

async function runPgbench({ runtime, repetition, network, config, recorder }) {
  const workloadTpcb = "pgbench-tpcb";
  const workloadSelect = "pgbench-select";
  const suffix = `${runtime}-${repetition}-${Date.now()}`;
  const server = `of-rb-pg-${suffix}`;
  const volume = await createVolume(`of-rb-pgdata-${suffix}`);
  const logDirectory = mkdtempSync(join(os.tmpdir(), "of-rb-pg-"));
  try {
    await createContainer({
      runtime,
      name: server,
      network,
      image: IMAGES.postgres,
      env: {
        POSTGRES_PASSWORD: "bench",
        POSTGRES_USER: "postgres",
        POSTGRES_DB: "bench",
      },
      mounts: [{ source: volume, target: "/var/lib/postgresql/data" }],
    });
    await startContainer(server);
    // Force TCP inside the server container: the image runs a temporary
    // socket-only server during init scripts, which must not count as ready.
    await waitForExec(server, ["pg_isready", "-h", "127.0.0.1", "-U", "postgres", "-d", "bench"], 120_000);

    const base = `pgbench -h ${server} -U postgres -d bench`;
    // Docker's embedded DNS can lag the server becoming ready. Retry the
    // unmeasured initialization so that race is not recorded as a runtime
    // failure.
    let initError = null;
    for (let attempt = 0; attempt < 10; attempt += 1) {
      try {
        await runEphemeral({
          runtime: "runc",
          name: `of-rb-pgclient-${suffix}-init-${attempt}`,
          network,
          image: IMAGES.postgres,
          env: { PGPASSWORD: "bench" },
          entrypoint: "/bin/sh",
          command: ["-c", `${base} -i -s ${config.pgScale} -q`],
          timeout: 180_000,
        });
        initError = null;
        break;
      } catch (error) {
        initError = error;
        await sleep(1000);
      }
    }
    if (initError) throw initError;

    for (const [workload, flag, prefix] of [
      [workloadTpcb, "", "tpcb"],
      [workloadSelect, "-S", "select"],
    ]) {
      for (const file of readdirSync(logDirectory)) {
        rmSync(join(logDirectory, file), { force: true });
      }
      try {
        const { stdout } = await runEphemeral({
          runtime: "runc",
          name: `of-rb-pgclient-${suffix}-${Date.now()}`,
          network,
          image: IMAGES.postgres,
          env: { PGPASSWORD: "bench" },
          mounts: [{ source: logDirectory, target: "/out" }],
          entrypoint: "/bin/sh",
          command: [
            "-c",
            `${base} ${flag} -c ${config.pgClients} -j ${config.pgThreads} ` +
              `-T ${config.pgDuration} -l --log-prefix=/out/${prefix}`,
          ],
        });
        recorder.ok(workload, runtime, repetition, "tps", parsePgbenchTps(stdout));
        const latencies = readPgbenchLatencies(logDirectory, prefix);
        if (latencies.length === 0) {
          throw new Error("pgbench produced no transaction log");
        }
        recorder.ok(workload, runtime, repetition, "latency_p50_ms", percentile(latencies, 0.5));
        recorder.ok(workload, runtime, repetition, "latency_p95_ms", percentile(latencies, 0.95));
        recorder.ok(workload, runtime, repetition, "latency_p99_ms", percentile(latencies, 0.99));
      } catch (error) {
        recorder.failed(workload, runtime, repetition, error);
      }
    }
  } catch (error) {
    recorder.failed(workloadTpcb, runtime, repetition, error);
    recorder.failed(workloadSelect, runtime, repetition, error);
  } finally {
    await docker(["rm", "-f", server], { allowFailure: true }).catch(() => {});
    resources.containers.delete(server);
    await docker(["volume", "rm", "-f", volume], { allowFailure: true }).catch(() => {});
    resources.volumes.delete(volume);
    rmSync(logDirectory, { recursive: true, force: true });
  }
}

function parseFortio(stdout) {
  let data;
  try {
    data = JSON.parse(stdout);
  } catch (error) {
    throw new Error(`fortio did not return JSON: ${sanitizeMessage(error.message)}`);
  }
  const codes = data.RetCodes ?? {};
  if (!codes["200"]) {
    throw new Error(`fortio returned no HTTP 200 responses: ${JSON.stringify(codes)}`);
  }
  const qps = Number(data.ActualQPS);
  const p99 = (data.DurationHistogram?.Percentiles ?? []).find(
    (entry) => Math.abs(Number(entry.Percentile) - 99) < 0.01,
  );
  if (!Number.isFinite(qps) || !p99) throw new Error("fortio JSON is missing QPS or p99 latency");
  return { qps, p99_ms: Number(p99.Value) * 1000 };
}

async function runHttp({ runtime, repetition, network, config, recorder }) {
  const suffix = `${runtime}-${repetition}-${Date.now()}`;
  const server = `of-rb-http-${suffix}`;
  try {
    await createContainer({
      runtime,
      name: server,
      network,
      image: IMAGES.nginx,
      command: [],
    });
    await startContainer(server);
    await waitForTcp(await containerIp(server), 80, 120_000);
    for (const [workload, keepalive] of [
      ["http-keepalive", true],
      ["http-close", false],
    ]) {
      try {
        const { stdout } = await runEphemeral({
          runtime: "runc",
          name: `of-rb-httpclient-${suffix}-${Date.now()}`,
          network,
          image: IMAGES.fortio,
          command: [
            "load",
            "-c",
            String(config.httpConnections),
            "-t",
            `${config.httpDuration}s`,
            "-qps",
            "0",
            `-keepalive=${keepalive}`,
            "-json",
            "-",
            `http://${await containerIp(server)}/`,
          ],
          timeout: (config.httpDuration + 60) * 1000,
        });
        const result = parseFortio(stdout);
        recorder.ok(workload, runtime, repetition, "requests_per_second", result.qps);
        recorder.ok(workload, runtime, repetition, "latency_p99_ms", result.p99_ms);
      } catch (error) {
        recorder.failed(workload, runtime, repetition, error);
      }
    }
  } catch (error) {
    recorder.failed("http-keepalive", runtime, repetition, error);
    recorder.failed("http-close", runtime, repetition, error);
  } finally {
    await docker(["rm", "-f", server], { allowFailure: true }).catch(() => {});
    resources.containers.delete(server);
  }
}

async function runFioTests({ runtime, repetition, network, config, recorder }) {
  const suffix = `${runtime}-${repetition}-${Date.now()}`;
  const volume = await createVolume(`of-rb-fiodata-${suffix}`);
  const targets = [
    { name: "volume", path: "/volume/fio.dat", mounts: [{ source: volume, target: "/volume" }] },
    { name: "rootfs", path: "/rootfs/fio.dat", mounts: [] },
  ];
  try {
    for (const target of targets) {
      const container = `of-rb-fio-${target.name}-${suffix}`;
      try {
        await createContainer({
          runtime,
          name: container,
          network,
          image: IMAGES.fio,
          entrypoint: "/bin/sleep",
          command: ["3600"],
          mounts: target.mounts,
        });
        await startContainer(container);
        await waitForExec(container, ["/bin/sh", "-c", `mkdir -p ${target.path.replace(/\/fio\.dat$/, "")}`], 60_000);
        for (const fsync of [0, 1]) {
          for (const rw of ["randread", "randwrite", "write"]) {
            const workload = `fio-${rw}-fsync${fsync}-${target.name}`;
            const metric = rw === "write" ? "bandwidth_mib_s" : "iops";
            try {
              const { stdout } = await docker(
                [
                  "exec",
                  container,
                  "fio",
                  "--name=bench",
                  `--filename=${target.path}`,
                  `--size=${config.fioSize}`,
                  `--rw=${rw}`,
                  "--bs",
                  rw === "write" ? "1m" : "4k",
                  // Keep the default synchronous engine and a single
                  // outstanding I/O: gVisor does not implement the full
                  // libaio/io_uring surface, and the goal is to compare the
                  // runtime paths, not to saturate a queue.
                  "--iodepth=1",
                  "--numjobs=1",
                  // Direct I/O keeps the result off gVisor's sandbox page
                  // cache; buffered random reads otherwise measure the
                  // Sentry cache rather than the disk path.
                  "--direct=1",
                  "--invalidate=1",
                  `--fsync=${fsync}`,
                  "--unlink=1",
                  "--time_based",
                  `--runtime=${config.fioDuration}`,
                  "--group_reporting",
                  "--output-format=json",
                ],
                { timeout: (config.fioDuration + 60) * 1000 },
              );
              const data = JSON.parse(stdout);
              const job = data.jobs?.[0];
              if (!job) throw new Error("fio JSON has no jobs entry");
              const side = rw === "randread" ? job.read : job.write;
              const value = rw === "write" ? Number(side.bw_bytes) / 1048576 : Number(side.iops);
              if (!Number.isFinite(value)) throw new Error("fio JSON is missing the throughput field");
              recorder.ok(workload, runtime, repetition, metric, value);
            } catch (error) {
              recorder.failed(workload, runtime, repetition, error);
            }
          }
        }
      } catch (error) {
        for (const fsync of [0, 1]) {
          for (const rw of ["randread", "randwrite", "write"]) {
            recorder.failed(`fio-${rw}-fsync${fsync}-${target.name}`, runtime, repetition, error);
          }
        }
      } finally {
        await docker(["rm", "-f", container], { allowFailure: true }).catch(() => {});
        resources.containers.delete(container);
      }
    }
  } finally {
    await docker(["volume", "rm", "-f", volume], { allowFailure: true }).catch(() => {});
    resources.volumes.delete(volume);
  }
}

async function runStartup({ runtime, repetition, network, config, recorder }) {
  for (let run = 0; run < config.startupRuns; run += 1) {
    const suffix = `${runtime}-${repetition}-${run}-${Date.now()}`;
    const container = `of-rb-startup-${suffix}`;
    const started = performance.now();
    try {
      await createContainer({
        runtime,
        name: container,
        network,
        image: IMAGES.nginx,
        command: [],
      });
      await startContainer(container);
      const ip = await containerIp(container);
      await waitForTcp(ip, 80, 120_000);
      recorder.ok("startup-nginx", runtime, repetition, "ready_ms", performance.now() - started);
    } catch (error) {
      recorder.failed("startup-nginx", runtime, repetition, error);
    } finally {
      await docker(["rm", "-f", container], { allowFailure: true }).catch(() => {});
      resources.containers.delete(container);
    }
  }
}

function readRssMib(pid) {
  try {
    const status = readFileSync(`/proc/${pid}/status`, "utf8");
    const match = /^VmRSS:\s+(\d+)\s+kB/m.exec(status);
    return match ? Number(match[1]) / 1024 : 0;
  } catch {
    return null;
  }
}

async function containerRssMib(container) {
  const pid = Number(await dockerOutput(["inspect", "--format", "{{.State.Pid}}", container]));
  if (Number.isInteger(pid) && pid > 0) {
    const cgroup = readFileSync(`/proc/${pid}/cgroup`, "utf8")
      .split("\n")
      .find((line) => line.startsWith("0::"));
    if (cgroup) {
      const relative = cgroup.slice(3);
      const processFile = join("/sys/fs/cgroup", relative, "cgroup.procs");
      if (existsSync(processFile)) {
        const pids = readFileSync(processFile, "utf8")
          .split(/\s+/)
          .filter(Boolean)
          .map(Number);
        let total = 0;
        let measured = 0;
        for (const processId of pids) {
          const rss = readRssMib(processId);
          if (rss !== null) {
            total += rss;
            measured += 1;
          }
        }
        if (measured > 0) return { mib: total, method: "cgroup-v2-vm-rss", processes: measured };
      }
    }
  }
  const usage = await dockerOutput(["stats", "--no-stream", "--format", "{{.MemUsage}}", container]);
  const match = /^([\d.]+)\s*([KMGT]?i?B)/.exec(usage);
  if (!match) throw new Error("could not read container memory usage");
  const units = { B: 1, KiB: 1 / 1024, MiB: 1, GiB: 1024, TiB: 1024 * 1024 };
  return { mib: Number(match[1]) * (units[match[2]] ?? 1), method: "docker-stats", processes: 0 };
}

async function runMemory({ runtime, repetition, network, config, recorder }) {
  const suffix = `${runtime}-${repetition}-${Date.now()}`;
  const container = `of-rb-memory-${suffix}`;
  try {
    await createContainer({
      runtime,
      name: container,
      network,
      image: IMAGES.nginx,
      command: [],
    });
    await startContainer(container);
    await waitForTcp(await containerIp(container), 80, 120_000);
    await sleep(config.memorySettleMs);
    const samples = [];
    for (let sample = 0; sample < config.memorySamples; sample += 1) {
      samples.push((await containerRssMib(container)).mib);
      await sleep(200);
    }
    const value = median(samples);
    if (!Number.isFinite(value)) throw new Error("no memory samples");
    recorder.ok("memory-idle-nginx", runtime, repetition, "rss_mib", value);
  } catch (error) {
    recorder.failed("memory-idle-nginx", runtime, repetition, error);
  } finally {
    await docker(["rm", "-f", container], { allowFailure: true }).catch(() => {});
    resources.containers.delete(container);
  }
}

async function buildProbeImage() {
  const tag = "of-runtime-bench-io-uring:local";
  resources.images.add(tag);
  const probeDirectory = join(SCRIPT_DIR, "io-uring");
  await docker(
    [
      "build",
      "--quiet",
      "--tag",
      tag,
      "--file",
      join(probeDirectory, "Dockerfile"),
      probeDirectory,
    ],
    { timeout: 600_000 },
  );
  return tag;
}

async function runCompatibility({ runtimes, network, recorder }) {
  const image = await buildProbeImage();
  const probes = [
    { name: "io_uring_setup", options: [] },
    {
      name: "io_uring_setup (seccomp unconfined)",
      options: ["seccomp=unconfined"],
    },
  ];
  for (const runtime of runtimes) {
    for (const probe of probes) {
      const container = `of-rb-iouring-${runtime}-${probe.options.length}-${Date.now()}`;
      try {
        await createContainer({
          runtime,
          name: container,
          network,
          image,
          command: [],
          extraSecurityOpts: probe.options,
        });
        await startContainer(container);
        const result = await docker(["wait", container], { timeout: 120_000 });
        const exitCode = Number(result.stdout.trim());
        const logs = await docker(["logs", container], { allowFailure: true, timeout: 60_000 });
        const detail = sanitizeMessage(`${logs.stdout}\n${logs.stderr}`);
        if (exitCode === 0) {
          recorder.compatibility(probe.name, runtime, "ok", "", exitCode);
        } else if (/Function not implemented|ENOSYS|io_uring.*not supported/i.test(detail)) {
          recorder.compatibility(probe.name, runtime, "unsupported", detail, exitCode);
        } else if (/Operation not permitted|EPERM/i.test(detail)) {
          recorder.compatibility(probe.name, runtime, "blocked", detail, exitCode);
        } else {
          recorder.compatibility(probe.name, runtime, "failed", detail || "probe failed", exitCode);
        }
      } catch (error) {
        recorder.compatibility(
          probe.name,
          runtime,
          "failed",
          sanitizeMessage(error.message),
          1,
        );
      } finally {
        await docker(["rm", "-f", container], { allowFailure: true }).catch(() => {});
        resources.containers.delete(container);
      }
    }
  }
}

async function collectEnvironment(runtimes) {
  const dockerVersion = await dockerOutput(["version", "--format", "{{.Server.Version}}"]);
  const driver = await dockerOutput(["info", "--format", "{{.Driver}}"]);
  let backing = "unknown";
  try {
    const status = JSON.parse(await dockerOutput(["info", "--format", "{{json .DriverStatus}}"]));
    for (const [key, value] of status) {
      if (key === "Backing Filesystem") backing = value;
    }
  } catch {
    backing = "unknown";
  }
  let runscVersion = "unknown";
  const runtimeInfo = JSON.parse(await dockerOutput(["info", "--format", "{{json .Runtimes}}"]));
  const runscPath = runtimeInfo?.runsc?.path ?? "runsc";
  try {
    const version = await execFileAsync(runscPath, ["--version"], { timeout: 30_000 });
    runscVersion = version.stdout.trim().split("\n")[0];
  } catch {
    runscVersion = "unknown";
  }
  let cpuModel = "unknown";
  try {
    const cpuinfo = readFileSync("/proc/cpuinfo", "utf8");
    const match = /^model name\s*:\s*(.+)$/m.exec(cpuinfo);
    if (match) cpuModel = match[1].trim();
  } catch {
    cpuModel = "unknown";
  }
  return {
    kernel: os.release(),
    cpu_model: cpuModel,
    cpus: os.cpus().length,
    memory_mib: Math.round(os.totalmem() / (1024 * 1024)),
    docker_version: dockerVersion,
    docker_storage_driver: driver,
    docker_backing_filesystem: backing,
    runsc_version: runscVersion,
    gvisor_platform: process.env.RUNSC_PLATFORM || "unknown",
    kvm_device: existsSync("/dev/kvm"),
    runtimes,
  };
}

async function assertDockerRuntimes(runtimes) {
  let info;
  try {
    info = JSON.parse(await dockerOutput(["info", "--format", "{{json .Runtimes}}"]));
  } catch (error) {
    throw new Error(`cannot read Docker runtimes: ${sanitizeMessage(error.message)}`);
  }
  for (const runtime of runtimes) {
    if (!info[runtime]) {
      throw new Error(
        runtime === "runsc"
          ? "Docker does not know the runsc runtime; install gVisor and run " +
            "`sudo runsc install -- --network=host` before benchmarking"
          : `Docker does not know the ${runtime} runtime`,
      );
    }
  }
}

async function preloadImages() {
  for (const image of Object.values(IMAGES)) {
    await docker(["pull", "--quiet", image], { timeout: 600_000 });
  }
}

function selected(workloads, group) {
  return workloads.includes("all") || workloads.includes(group);
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    console.log(usage());
    return 0;
  }
  if (process.platform !== "linux") {
    throw new Error(
      "the runtime benchmark needs Linux: runsc only runs on Linux and memory sampling reads cgroup v2",
    );
  }
  keepProbeImage = args.keepProbeImage;
  mkdirSync(args.out, { recursive: true });
  console.log("checking Docker and runtimes");
  await assertDockerRuntimes(args.runtimes);
  console.log("pulling pinned images");
  await preloadImages();

  const environment = await collectEnvironment(args.runtimes);
  const network = `of-rb-net-${process.pid}-${Date.now()}`;
  resources.networks.add(network);
  await docker(["network", "create", "--driver", "bridge", network]);

  const recorder = new Recorder(args.runtimes, args.repetitions);
  const config = {
    mode: args.quick ? "quick" : "full",
    repetitions: args.repetitions,
    runtimes: args.runtimes,
    distributions: {
      pgbench_scale: args.pgScale,
      pgbench_clients: args.pgClients,
      pgbench_threads: args.pgThreads,
      pgbench_duration_s: args.pgDuration,
      http_connections: args.httpConnections,
      http_duration_s: args.httpDuration,
      fio_runtime_s: args.fioDuration,
      fio_size: args.fioSize,
      startup_runs_per_repetition: args.startupRuns,
      memory_samples: args.memorySamples,
    },
  };

  const startedAt = new Date().toISOString();
  try {
    for (let repetition = 0; repetition < args.repetitions; repetition += 1) {
      for (const runtime of runtimeOrder(args.runtimes, repetition)) {
        const label = `[rep ${repetition + 1}/${args.repetitions}] ${runtime}`;
        if (selected(args.workloads, "pgbench")) {
          console.log(`${label}: pgbench`);
          await runPgbench({ runtime, repetition, network, config: args, recorder });
        }
        if (selected(args.workloads, "http")) {
          console.log(`${label}: http`);
          await runHttp({ runtime, repetition, network, config: args, recorder });
        }
        if (selected(args.workloads, "fio")) {
          console.log(`${label}: fio`);
          await runFioTests({ runtime, repetition, network, config: args, recorder });
        }
        if (selected(args.workloads, "startup")) {
          console.log(`${label}: startup`);
          await runStartup({ runtime, repetition, network, config: args, recorder });
        }
        if (selected(args.workloads, "memory")) {
          console.log(`${label}: memory`);
          await runMemory({ runtime, repetition, network, config: args, recorder });
        }
      }
    }
    if (selected(args.workloads, "compat")) {
      console.log("compatibility smoke: io_uring");
      await runCompatibility({ runtimes: args.runtimes, network, recorder });
    }
  } finally {
    if (!args.keepProbeImage) {
      // The probe image is built by this run and tagged locally; public images
      // stay in the Docker cache for the next run.
      await cleanup();
    }
  }

  const results = {
    schema: 1,
    started_at: startedAt,
    finished_at: new Date().toISOString(),
    environment,
    config,
    observations: recorder.observations,
  };
  const resultsPath = join(args.out, "results.json");
  writeFileSync(resultsPath, `${JSON.stringify(results, null, 2)}\n`);
  console.log(`wrote ${resultsPath}`);

  const { markdownPath, summaryPath, summary } = writeReport(results, args.out);
  console.log(`wrote ${markdownPath}`);
  console.log(`wrote ${summaryPath}`);

  const broken = summary.rows.filter((row) =>
    args.runtimes.some((runtime) => !row.runtimes[runtime] || row.runtimes[runtime].ok === 0),
  );
  if (broken.length > 0) {
    console.error(
      `no successful samples for: ${broken
        .map((row) => `${row.workload}/${row.metric}`)
        .join(", ")}`,
    );
    return 1;
  }
  return 0;
}

process.on("SIGINT", async () => {
  await cleanup();
  process.exit(130);
});
process.on("SIGTERM", async () => {
  await cleanup();
  process.exit(143);
});

main()
  .then(async (code) => {
    await cleanup();
    process.exitCode = code;
  })
  .catch(async (error) => {
    await cleanup();
    console.error(sanitizeMessage(error.message));
    process.exitCode = 2;
  });
