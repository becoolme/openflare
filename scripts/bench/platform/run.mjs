#!/usr/bin/env node
// Platform benchmark: raw workerd, OpenFlare ingress, Miniflare, optional
// external deployment.
//
// The harness starts each target itself, sends one keep-alive HTTP/1.1 load
// pattern over loopback, and records throughput, latency percentiles, process
// RSS and spawn-to-first-response time. `report.mjs` owns the statistics and
// rendering so the unit tests can run without any runtime binary.
//
// Every target serves the same worker source: /plain touches no binding, /kv
// does one KV read and /d1 does one indexed D1 read. The measured path never
// writes; /seed creates the row once before the load starts.
//
// Nothing written here contains a hostname, username or checkout path. The
// environment block records the CPU model, logical core count and memory.

import { execFile, execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  closeSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import { createRequire } from "node:module";
import { basename, dirname, join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import {
  aggregateRuns,
  bindingOverhead,
  median,
  percentile,
  renderMarkdown,
  writeDocsSection,
  writeSiteDocument,
} from "./report.mjs";

const execFileAsync = promisify(execFile);
const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, "../../..");
const FIXTURE_DIR = join(HERE, "worker");
const PAYLOAD = "openflare-bench-ok\n";
const PAYLOAD_BYTES = Buffer.byteLength(PAYLOAD);
const WORKERD_LOCK = JSON.parse(
  readFileSync(join(REPO_ROOT, "deploy/docker/workerd.lock"), "utf8"),
);

const CAVEATS = [
  "All targets run on one machine over loopback; the load generator shares the CPU with every server.",
  `Responses are a ${PAYLOAD_BYTES}-byte text body over keep-alive HTTP/1.1. This is not a static-asset, TLS, streaming or large-payload benchmark.`,
  "There is no global edge, anycast, volumetric DDoS absorption or multi-region failover in this measurement.",
  "OpenFlare and Miniflare are single-host local processes here. A Cloudflare row, when present, comes from a user-supplied deployment and is not produced by CI.",
  "Scale-to-zero wake latency is not measured. Recorded cold start is the time from starting the target process to its first HTTP 200 response.",
  "Miniflare bundles its own workerd build, which can differ from the pin used by the raw and OpenFlare targets. Runtime versions are recorded per target.",
  "Each repetition reports its own percentiles; the aggregate shown is the median of those per-repetition percentiles.",
  "Numbers are environment-specific. Compare targets from the same run and treat this as a runtime sanity check, not a capacity plan.",
];

function usage() {
  return `usage: scripts/bench/platform-bench.sh [options]

  --quick                 one short repetition per scenario
  --out DIR               output directory (default bench-results/platform)
  --targets LIST          workerd,openflare,miniflare,cloudflare
  --scenarios LIST        plain,kv,d1 (default all that a target supports)
  --duration SECONDS      measured load per sample (default 5, quick 1)
  --warmup SECONDS        warm-up before each scenario (default 1, quick 0.2)
  --connections N         concurrent keep-alive connections (default 32, quick 8)
  --repetitions N         measured samples per scenario (default 3, quick 1)
  --workerd PATH          pinned workerd binary
  --of PATH               source-built of binary (siblings of of are used)
  --facade-dist DIR       facade directory (default <repo>/facade)
  --cloudflare-url URL    optional deployed worker base URL
  --cloudflare-region NAME  label for that deployment
  --publish-site PATH     write the site's benchmark JSON
  --update-docs PATH      replace the generated section in docs/benchmark.md
  --keep                  keep the temporary workspace for debugging
  --help                  show this text
`;
}

export function parseArgs(argv) {
  const args = {
    quick: false,
    out: "bench-results/platform",
    targets: ["workerd", "openflare", "miniflare"],
    scenarios: ["plain", "kv", "d1"],
    duration: null,
    warmup: null,
    connections: null,
    repetitions: null,
    workerd: process.env.OF_BENCH_WORKERD || process.env.WORKERD_BIN || "",
    of: process.env.OF_BENCH_OF || "",
    facadeDist: process.env.OF_FACADE_DIST || join(REPO_ROOT, "facade"),
    cloudflareUrl: "",
    cloudflareRegion: "",
    publishSite: "",
    updateDocs: "",
    keep: false,
    help: false,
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
      case "--out":
        args.out = next();
        break;
      case "--targets":
        args.targets = next().split(",").map((value) => value.trim()).filter(Boolean);
        break;
      case "--scenarios":
        args.scenarios = next().split(",").map((value) => value.trim()).filter(Boolean);
        break;
      case "--duration":
        args.duration = Number(next());
        break;
      case "--warmup":
        args.warmup = Number(next());
        break;
      case "--connections":
        args.connections = Number(next());
        break;
      case "--repetitions":
        args.repetitions = Number(next());
        break;
      case "--workerd":
        args.workerd = next();
        break;
      case "--of":
        args.of = next();
        break;
      case "--facade-dist":
        args.facadeDist = next();
        break;
      case "--cloudflare-url":
        args.cloudflareUrl = next();
        break;
      case "--cloudflare-region":
        args.cloudflareRegion = next();
        break;
      case "--publish-site":
        args.publishSite = next();
        break;
      case "--update-docs":
        args.updateDocs = next();
        break;
      case "--keep":
        args.keep = true;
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
  const defaults = args.quick
    ? { duration: 1, warmup: 0.2, connections: 8, repetitions: 1 }
    : { duration: 5, warmup: 1, connections: 32, repetitions: 3 };
  args.duration = args.duration ?? defaults.duration;
  args.warmup = args.warmup ?? defaults.warmup;
  args.connections = args.connections ?? defaults.connections;
  args.repetitions = args.repetitions ?? defaults.repetitions;
  for (const [name, value] of [
    ["duration", args.duration],
    ["warmup", args.warmup],
  ]) {
    if (!Number.isFinite(value) || value < 0) throw new Error(`--${name} must be a non-negative number`);
  }
  for (const [name, value] of [
    ["connections", args.connections],
    ["repetitions", args.repetitions],
  ]) {
    if (!Number.isInteger(value) || value < 1) throw new Error(`--${name} must be a positive integer`);
  }
  if (args.duration < 0.5) throw new Error("--duration must be at least 0.5 seconds");
  const knownTargets = new Set(["workerd", "openflare", "miniflare", "cloudflare"]);
  for (const target of args.targets) {
    if (!knownTargets.has(target)) throw new Error(`unknown target: ${target}`);
  }
  const knownScenarios = new Set(["plain", "kv", "d1"]);
  for (const scenario of args.scenarios) {
    if (!knownScenarios.has(scenario)) throw new Error(`unknown scenario: ${scenario}`);
  }
  if (args.targets.includes("cloudflare") && !args.cloudflareUrl) {
    throw new Error("--targets cloudflare needs --cloudflare-url");
  }
  return args;
}

function sha256File(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function gitCommit() {
  try {
    return execFileSync("git", ["-C", REPO_ROOT, "rev-parse", "--short", "HEAD"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    return null;
  }
}

function platformKey() {
  const arch = os.arch();
  if (os.platform() === "linux") return arch === "arm64" ? "linux-arm64" : "linux-x64";
  if (os.platform() === "darwin") return arch === "arm64" ? "darwin-arm64" : "darwin-x64";
  return null;
}

function workerdInfo(binary) {
  const info = {
    version: null,
    sha256: null,
    pinned: false,
    lock_version: WORKERD_LOCK.version ?? null,
  };
  if (!binary) return info;
  try {
    const output = execFileSync(binary, ["--version"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
    const match = /workerd\s+(\S+)/i.exec(output);
    info.version = match ? match[1] : output.trim().split("\n")[0];
  } catch {
    // Version is informational; the run below fails if the binary is unusable.
  }
  try {
    info.sha256 = sha256File(binary);
    const key = platformKey();
    const expected = key ? WORKERD_LOCK.artifacts?.[key]?.binarySha256 : null;
    info.pinned = Boolean(expected) && info.sha256 === expected;
    info.lock_version = WORKERD_LOCK.version ?? info.lock_version;
  } catch {
    // Missing binary is reported by startup.
  }
  return info;
}

function environmentInfo(workerdBinary) {
  const cpus = os.cpus();
  return {
    os: `${os.platform()} ${os.release()}`,
    arch: os.arch(),
    cpu_model: (cpus[0]?.model ?? "unknown").trim(),
    cpu_count: cpus.length,
    memory_mib: Math.round(os.totalmem() / (1024 * 1024)),
    node_version: process.version,
    git_commit: gitCommit(),
    workerd: workerdInfo(workerdBinary),
  };
}

function resolveBinary(explicit, commandName, candidates, envNames = []) {
  for (const value of [explicit, ...envNames.map((name) => process.env[name]).filter(Boolean)]) {
    if (!value) continue;
    const path = resolve(value);
    if (existsSync(path)) return path;
  }
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  for (const dir of (process.env.PATH ?? "").split(":")) {
    if (!dir) continue;
    const candidate = join(dir, commandName);
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

async function freePort() {
  const server = net.createServer();
  await new Promise((resolvePromise, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolvePromise);
  });
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  await new Promise((resolvePromise) => server.close(resolvePromise));
  return port;
}

function httpGet(url, timeoutMs = 5000) {
  return new Promise((resolvePromise, reject) => {
    const request = http.get(url, { timeout: timeoutMs }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () => {
        resolvePromise({
          status: response.statusCode ?? 0,
          body: Buffer.concat(chunks).toString("utf8"),
        });
      });
    });
    request.on("timeout", () => request.destroy(new Error("request timeout")));
    request.on("error", reject);
  });
}

function tailFile(path, lines = 20) {
  try {
    const text = readFileSync(path, "utf8").trimEnd().split("\n");
    return text.slice(-lines).join("\n");
  } catch {
    return "";
  }
}

async function waitForHttp(url, { deadlineMs = 120_000, child = null, logPath = "" } = {}) {
  const deadline = performance.now() + deadlineMs;
  let lastError = null;
  while (performance.now() < deadline) {
    if (child && child.exitCode !== null) {
      const tail = tailFile(logPath);
      throw new Error(`target exited with code ${child.exitCode}${tail ? `:\n${tail}` : ""}`);
    }
    try {
      const response = await httpGet(url, 1000);
      if (response.status === 200) return response;
      lastError = new Error(`status ${response.status}`);
    } catch (error) {
      lastError = error;
    }
    await sleep(100);
  }
  const tail = tailFile(logPath);
  throw new Error(`target did not become ready: ${lastError?.message ?? "timeout"}${tail ? `\n${tail}` : ""}`);
}

async function sampleProcesses(rootPid, includeRoot) {
  let rows;
  try {
    const { stdout } = await execFileAsync("ps", ["-axo", "pid=,ppid=,rss=,comm="], { encoding: "utf8" });
    rows = stdout
      .split("\n")
      .map((line) => {
        const match = /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(.*)$/.exec(line);
        return match
          ? { pid: Number(match[1]), ppid: Number(match[2]), rss_kib: Number(match[3]), comm: match[4] }
          : null;
      })
      .filter(Boolean);
  } catch {
    return { workerd_mib: null, tree_mib: null };
  }
  const children = new Map();
  for (const row of rows) {
    if (!children.has(row.ppid)) children.set(row.ppid, []);
    children.get(row.ppid).push(row);
  }
  const selected = [];
  const queue = [rootPid];
  while (queue.length > 0) {
    const pid = queue.shift();
    for (const row of children.get(pid) ?? []) {
      selected.push(row);
      queue.push(row.pid);
    }
  }
  const all = includeRoot ? [...selected, ...rows.filter((row) => row.pid === rootPid)] : selected;
  const treeRss = all.reduce((sum, row) => sum + row.rss_kib, 0);
  const workerdRss = all
    .filter((row) => basename(row.comm).replace(/ \(deleted\)$/, "") === "workerd")
    .reduce((sum, row) => sum + row.rss_kib, 0);
  return {
    workerd_mib: workerdRss / 1024,
    tree_mib: treeRss / 1024,
  };
}

function rssStats(samples, { treeAvailable }) {
  const workerd = samples.map((sample) => sample.workerd_mib).filter(Number.isFinite);
  const tree = treeAvailable
    ? samples.map((sample) => sample.tree_mib).filter(Number.isFinite)
    : [];
  return {
    workerd_median: median(workerd),
    workerd_peak: workerd.length > 0 ? Math.max(...workerd) : null,
    tree_median: median(tree),
    tree_peak: tree.length > 0 ? Math.max(...tree) : null,
  };
}

function loadOptions(rawUrl, agent) {
  const url = new URL(rawUrl);
  return {
    hostname: url.hostname,
    port: url.port || 80,
    path: `${url.pathname}${url.search}`,
    method: "GET",
    agent,
    headers: { connection: "keep-alive" },
  };
}

function oneRequest(options) {
  return new Promise((resolvePromise, reject) => {
    const started = performance.now();
    const request = http.request(options, (response) => {
      response.on("data", () => {});
      response.on("end", () => {
        resolvePromise({
          latency_ms: performance.now() - started,
          status: response.statusCode ?? 0,
        });
      });
    });
    request.setTimeout(5000, () => request.destroy(new Error("request timeout")));
    request.on("error", reject);
    request.end();
  });
}

class KeepAliveAgent extends http.Agent {
  createConnection(options, callback) {
    const socket = super.createConnection(options, callback);
    if (socket && typeof socket.setNoDelay === "function") socket.setNoDelay(true);
    return socket;
  }
}

async function runLoad({ url, durationMs, connections, rootPid, includeTree, onSample }) {
  const agent = new KeepAliveAgent({ keepAlive: true, maxSockets: connections });
  const options = loadOptions(url, agent);
  const latencies = [];
  let requests = 0;
  let errors = 0;
  let non200 = 0;
  const deadline = performance.now() + durationMs;
  let sampling = true;
  let samplingInFlight = false;
  // Never run `ps` synchronously on this loop: the load generator and the
  // sample timer share the event loop, and a blocking process-table read
  // shows up as fake p95/p99 tails in the numbers.
  const sampler = onSample
    ? setInterval(() => {
        if (!sampling || samplingInFlight) return;
        samplingInFlight = true;
        sampleProcesses(rootPid, includeTree)
          .then((sample) => onSample(sample))
          .catch(() => {})
          .finally(() => {
            samplingInFlight = false;
          });
      }, 500)
    : null;

  const worker = async () => {
    while (performance.now() < deadline) {
      try {
        const result = await oneRequest(options);
        requests += 1;
        if (result.status === 200) latencies.push(result.latency_ms);
        else non200 += 1;
      } catch {
        errors += 1;
        await sleep(2);
      }
    }
  };

  const started = performance.now();
  await Promise.all(Array.from({ length: connections }, worker));
  const elapsedMs = performance.now() - started;
  sampling = false;
  if (sampler) clearInterval(sampler);
  agent.destroy();
  return {
    requests,
    errors: errors + non200,
    elapsed_ms: elapsedMs,
    requests_per_second: requests > 0 ? requests / (elapsedMs / 1000) : 0,
    latency_ms: {
      p50: percentile(latencies, 0.5),
      p95: percentile(latencies, 0.95),
      p99: percentile(latencies, 0.99),
      mean: latencies.length > 0 ? latencies.reduce((sum, value) => sum + value, 0) / latencies.length : null,
    },
  };
}

function spawnLogged(command, args, { cwd, env = {} }) {
  const logPath = join(cwd, "target.log");
  const fd = openSync(logPath, "w");
  const child = spawn(command, args, {
    cwd,
    env: {
      ...process.env,
      NO_COLOR: "1",
      OF_NO_UPDATE_CHECK: "1",
      ...env,
    },
    detached: process.platform !== "win32",
    stdio: ["ignore", fd, fd],
  });
  closeSync(fd);
  return { child, logPath };
}

async function stopChild(child) {
  if (!child || child.exitCode !== null) return;
  const signal = (name) => {
    try {
      if (process.platform === "win32") child.kill(name);
      else process.kill(-child.pid, name);
    } catch {
      try {
        child.kill(name);
      } catch {
        // Already gone.
      }
    }
  };
  signal("SIGTERM");
  const exited = await Promise.race([
    new Promise((resolvePromise) => child.once("exit", resolvePromise)),
    sleep(8000).then(() => "timeout"),
  ]);
  if (exited === "timeout") signal("SIGKILL");
  await sleep(100);
}

function baseUrl(port) {
  return `http://127.0.0.1:${port}`;
}

async function seedTarget(base, scenarios) {
  await httpGet(`${base}/seed`, 15_000);
  const plain = await httpGet(`${base}/plain`);
  if (plain.status !== 200 || plain.body !== PAYLOAD) {
    throw new Error(`/plain returned ${plain.status} with ${JSON.stringify(plain.body)}`);
  }
  for (const scenario of scenarios) {
    if (scenario === "plain") continue;
    const response = await httpGet(`${base}/${scenario}`, 15_000);
    if (response.status !== 200 || !response.body.includes("openflare-bench-ok")) {
      throw new Error(`/${scenario} returned ${response.status} with ${JSON.stringify(response.body)}`);
    }
  }
}

async function startRawWorkerd({ workerd, workspace }) {
  const port = await freePort();
  const dir = join(workspace, "workerd");
  mkdirSync(dir, { recursive: true });
  cpSync(join(FIXTURE_DIR, "worker.js"), join(dir, "worker.js"));
  writeFileSync(
    join(dir, "config.capnp"),
    `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [
    ( name = "bench", worker = (
      modules = [ ( name = "worker.js", esModule = embed "worker.js" ) ],
      compatibilityDate = "2024-09-25",
    ) ),
  ],
  sockets = [ ( name = "http", address = "127.0.0.1:${port}", http = (), service = "bench" ) ],
);
`,
  );
  const startedAt = performance.now();
  const { child, logPath } = spawnLogged(workerd, ["serve", "config.capnp"], { cwd: dir });
  const base = baseUrl(port);
  await waitForHttp(`${base}/plain`, { child, logPath });
  return {
    target: {
      id: "workerd",
      label: "raw workerd",
      kind: "workerd",
      runtime: `workerd ${workerdInfo(workerd).version ?? "unknown"}`,
      runtime_version: workerdInfo(workerd).version,
      cold_start_ms: performance.now() - startedAt,
      scenarios: ["plain"],
      root_pid: child.pid,
      include_tree: true,
      base,
    },
    stop: () => stopChild(child),
  };
}

async function startOpenFlare({ of, workerd, facadeDist, workspace }) {
  const port = await freePort();
  const dir = join(workspace, "of");
  mkdirSync(dir, { recursive: true });
  const workerDir = join(dir, "worker");
  cpSync(FIXTURE_DIR, workerDir, { recursive: true });
  const siblings = {
    "--of-host-bin": join(dirname(of), "of-host"),
    "--of-provider-bin": join(dirname(of), "of-provider"),
    "--of-sql-bin": join(dirname(of), "of-sql"),
  };
  const args = [
    "dev",
    workerDir,
    "--no-watch",
    "--no-logs",
    "--listen",
    `127.0.0.1:${port}`,
    "--workerd",
    workerd,
    "--facade-dist",
    facadeDist,
  ];
  for (const [flag, path] of Object.entries(siblings)) {
    if (existsSync(path)) args.push(flag, path);
  }
  const startedAt = performance.now();
  const { child, logPath } = spawnLogged(of, args, {
    cwd: dir,
    env: { OF_WORKERD_DOWNLOAD: "0" },
  });
  const base = baseUrl(port);
  await waitForHttp(`${base}/plain`, { child, logPath, deadlineMs: 180_000 });
  let version = null;
  try {
    version = execFileSync(of, ["--version"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch {
    version = "of (unknown version)";
  }
  return {
    target: {
      id: "openflare",
      label: "OpenFlare ingress (one tenant)",
      kind: "openflare",
      runtime: version,
      runtime_version: version,
      cold_start_ms: performance.now() - startedAt,
      scenarios: ["plain", "kv", "d1"],
      root_pid: child.pid,
      include_tree: true,
      base,
    },
    stop: () => stopChild(child),
  };
}

async function startMiniflare({ workspace }) {
  let miniflare;
  try {
    miniflare = await import("miniflare");
  } catch (error) {
    throw new Error(`miniflare is not installed (${error.message})`);
  }
  if (typeof miniflare.Miniflare !== "function" || typeof miniflare.convertV4MiniflareOptions !== "function") {
    throw new Error("installed miniflare does not expose the expected API");
  }
  const dir = join(workspace, "miniflare");
  mkdirSync(dir, { recursive: true });
  const options = miniflare.convertV4MiniflareOptions({
    host: "127.0.0.1",
    port: 0,
    modules: true,
    scriptPath: join(FIXTURE_DIR, "worker.js"),
    compatibilityDate: "2024-09-25",
    kvNamespaces: ["CACHE"],
    d1Databases: ["DB"],
    logRequests: false,
    verbose: false,
    telemetry: { enabled: false },
    resourcePersistencePath: dir,
  });
  const startedAt = performance.now();
  const instance = new miniflare.Miniflare(options);
  const readyUrl = await instance.ready;
  const base = readyUrl.href.replace(/\/$/, "");
  await waitForHttp(`${base}/plain`, { deadlineMs: 60_000 });
  let packageVersion = "unknown";
  let workerdVersion = null;
  try {
    const require = createRequire(join(REPO_ROOT, "package.json"));
    const miniflarePkg = JSON.parse(readFileSync(require.resolve("miniflare/package.json"), "utf8"));
    packageVersion = miniflarePkg.version;
    const workerdRequire = createRequire(require.resolve("miniflare/package.json"));
    workerdVersion = JSON.parse(readFileSync(workerdRequire.resolve("workerd/package.json"), "utf8")).version;
  } catch {
    // Version strings are informational.
  }
  return {
    target: {
      id: "miniflare",
      label: "Miniflare (local)",
      kind: "miniflare",
      runtime: `miniflare ${packageVersion} / workerd ${workerdVersion ?? "unknown"}`,
      runtime_version: workerdVersion,
      cold_start_ms: performance.now() - startedAt,
      scenarios: ["plain", "kv", "d1"],
      root_pid: process.pid,
      include_tree: false,
      base,
    },
    stop: async () => {
      await instance.dispose();
    },
  };
}

function startExternal(args) {
  return {
    target: {
      id: "cloudflare",
      label: args.cloudflareRegion
        ? `Cloudflare (${args.cloudflareRegion})`
        : "Cloudflare (external deployment)",
      kind: "cloudflare",
      runtime: "Cloudflare Workers (user deployment)",
      runtime_version: null,
      cold_start_ms: null,
      scenarios: ["plain", "kv", "d1"],
      root_pid: null,
      include_tree: false,
      base: args.cloudflareUrl.replace(/\/$/, ""),
    },
    stop: async () => {},
  };
}

async function benchmarkTarget(started, args) {
  const target = started.target;
  await seedTarget(target.base, target.scenarios.filter((name) => args.scenarios.includes(name)));
  const scenarios = {};
  for (const scenario of target.scenarios) {
    if (!args.scenarios.includes(scenario)) continue;
    const url = `${target.base}/${scenario}`;
    if (args.warmup > 0) {
      await runLoad({
        url,
        durationMs: args.warmup * 1000,
        connections: args.connections,
        rootPid: target.root_pid,
        includeTree: target.include_tree,
        onSample: null,
      });
    }
    const runs = [];
    for (let repetition = 0; repetition < args.repetitions; repetition += 1) {
      const rssSamples = [];
      const load = await runLoad({
        url,
        durationMs: args.duration * 1000,
        connections: args.connections,
        rootPid: target.root_pid,
        includeTree: target.include_tree,
        onSample: (sample) => rssSamples.push(sample),
      });
      runs.push({ ...load, rss_mib: rssStats(rssSamples, { treeAvailable: target.include_tree }) });
    }
    const aggregate = aggregateRuns(runs);
    aggregate.runs = runs;
    scenarios[scenario] = aggregate;
  }
  target.scenarios = scenarios;
  return target;
}

function resultTarget(target) {
  const { root_pid: _rootPid, include_tree: _includeTree, base: _base, ...clean } = target;
  return clean;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    process.stdout.write(usage());
    return;
  }
  const workerd = resolveBinary(
    args.workerd,
    "workerd",
    [
      join(REPO_ROOT, ".ci/workerd/workerd"),
      join(REPO_ROOT, ".workerd/workerd"),
      join(REPO_ROOT, "workerd"),
    ],
    ["OF_BENCH_WORKERD", "WORKERD_BIN"],
  );
  const of = resolveBinary(
    args.of,
    "of",
    [join(REPO_ROOT, "target/release/of"), join(REPO_ROOT, "target/debug/of")],
    ["OF_BENCH_OF", "OF_BIN"],
  );
  if (!workerd) throw new Error("workerd binary not found; pass --workerd PATH");
  if (args.targets.includes("openflare") && !of) {
    throw new Error("of binary not found for the OpenFlare target; pass --of PATH");
  }
  if (args.targets.includes("openflare") && !existsSync(join(args.facadeDist, "manifest.json"))) {
    throw new Error(`facade dist not found at ${args.facadeDist}; pass --facade-dist DIR`);
  }

  const workspace = mkdtempSync(join(os.tmpdir(), "openflare-bench-"));
  const results = {
    schema_version: 1,
    generated_at: new Date().toISOString(),
    environment: environmentInfo(workerd),
    config: {
      quick: args.quick,
      duration_ms: Math.round(args.duration * 1000),
      warmup_ms: Math.round(args.warmup * 1000),
      connections: args.connections,
      repetitions: args.repetitions,
      payload_bytes: PAYLOAD_BYTES,
      scenarios: args.scenarios,
      targets: args.targets,
    },
    targets: [],
    skipped_targets: [],
    binding_overhead: [],
    caveats: CAVEATS,
  };

  for (const kind of args.targets) {
    let started;
    try {
      if (kind === "workerd") {
        started = await startRawWorkerd({ workerd, workspace });
      } else if (kind === "openflare") {
        started = await startOpenFlare({ of, workerd, facadeDist: resolve(args.facadeDist), workspace });
      } else if (kind === "miniflare") {
        started = await startMiniflare({ workspace });
      } else {
        started = startExternal(args);
        await waitForHttp(`${started.target.base}/plain`, { deadlineMs: 30_000 });
      }
    } catch (error) {
      if (kind === "miniflare") {
        const reason = /not installed|Cannot find package/i.test(error.message)
          ? "miniflare is not installed in this checkout"
          : "miniflare failed to start";
        results.skipped_targets.push({
          id: "miniflare",
          label: "Miniflare (local)",
          reason,
        });
        process.stderr.write(`skipping miniflare: ${error.message}\n`);
        continue;
      }
      throw error;
    }
    try {
      const target = await benchmarkTarget(started, args);
      results.targets.push(resultTarget(target));
      process.stdout.write(`measured ${target.label}\n`);
    } finally {
      await started.stop();
    }
  }

  results.binding_overhead = bindingOverhead(results.targets);
  const outDir = resolve(args.out);
  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, "results.json"), `${JSON.stringify(results, null, 2)}\n`);
  writeFileSync(join(outDir, "report.md"), renderMarkdown(results));

  if (args.publishSite) writeSiteDocument(results, resolve(args.publishSite));
  if (args.updateDocs) writeDocsSection(results, resolve(args.updateDocs));

  process.stdout.write(`wrote ${join(outDir, "results.json")}\n`);
  process.stdout.write(`wrote ${join(outDir, "report.md")}\n`);
  if (args.publishSite) process.stdout.write(`published ${resolve(args.publishSite)}\n`);
  if (args.updateDocs) process.stdout.write(`updated ${resolve(args.updateDocs)}\n`);
  if (args.keep) process.stdout.write(`kept workspace ${workspace}\n`);
  else rmSync(workspace, { recursive: true, force: true });
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    process.stderr.write(`platform-bench: ${error.stack ?? error.message}\n`);
    process.exitCode = 1;
  });
}
