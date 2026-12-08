#!/usr/bin/env node
/**
 * conformance/security/run.mjs -- replay published workerd/V8 vulnerability
 * reproductions against the pinned runtime.
 *
 * The suite answers one question that a version string cannot: is the
 * runtime we ship actually fixed? Every case carries a public reproduction
 * (a JS/Wasm snippet, a request sequence) and the safe outcome a fixed
 * runtime must produce. The harness runs one `workerd serve` process per
 * case, under the sandbox shape OpenFlare renders for tenants:
 *
 *   - `globalOutbound` is a network service that allows only `public` and
 *     denies `private`, `local`, `unix` and `unix-abstract` (the
 *     `outbound-network` policy from `of-config`);
 *   - the worker gets `limits = (...)` from the same quota rule
 *     `of-config` uses (only dimensions declared away from the platform
 *     default are emitted);
 *   - no bindings, no facade services, no shared state with another case.
 *
 * The process is put in its own process group and bounded by wall-clock,
 * CPU-time, file-size and open-file limits; a case that hangs or crashes is
 * killed with SIGKILL and reported as a failure. Address-space limits are
 * deliberately not applied: the pinned runtime reserves tens of gigabytes
 * of virtual address space for tcmalloc (the same reason the `real-workerd`
 * CI job sets `vm.overcommit_memory=1`). Isolate memory is bounded by the
 * case's `memoryMb` quota instead.
 *
 *   node conformance/security/run.mjs --workerd <path> [options]
 *
 * The regression corpus is `conformance/security/cases/`; see
 * `docs/security-regression.md` for the case format and the process for
 * adding a case.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const SCHEMA_VERSION = 1;
export const CASE_SCHEMA_VERSION = 1;

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CASES_DIR = path.join(HERE, "cases");
const SANDBOX_FILE = path.join(HERE, "sandbox.json");

/** Platform quota defaults. Mirrors
 * `snapshot-protocol::compute_desired::WorkerQuotas::platform_default`.
 * A dimension equal to its default is "not declared" and is not emitted, so
 * the rendered `limits` group matches `of-config`'s `emit_worker_limits`. */
export const PLATFORM_QUOTAS = Object.freeze({
  cpuMs: 50,
  memoryMb: 128,
  subrequests: 50,
  outboundConnections: 16,
});

const COMPONENTS = new Set(["v8", "workerd", "capnproto", "brotli"]);
const MODULE_TYPES = new Set(["esModule", "wasm", "text", "data", "json"]);
const ID_RE = /^[a-z0-9][a-z0-9-]*$/;
const MODULE_NAME_RE = /^[A-Za-z0-9._/-]+$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const FLAG_RE = /^[a-z0-9_]+$/;

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

/** The sandbox profile shared with `of-config/tests/security_sandbox.rs`.
 * Keeping it in JSON means the Rust parity test and this renderer read the
 * same policy instead of each carrying a copy. */
export function loadSandbox(file = SANDBOX_FILE) {
  const doc = readJson(file);
  if (doc.schemaVersion !== 1) throw new Error(`${file}: schemaVersion must be 1`);
  const network = doc.network ?? {};
  if (typeof network.service !== "string" || !network.service) {
    throw new Error(`${file}: network.service is required`);
  }
  for (const key of ["allow", "deny"]) {
    if (!Array.isArray(network[key]) || network[key].some((v) => typeof v !== "string")) {
      throw new Error(`${file}: network.${key} must be a string array`);
    }
  }
  if (!network.deny.includes("private") || !network.deny.includes("local")) {
    throw new Error(`${file}: network.deny must cover private and local addresses`);
  }
  const worker = doc.worker ?? {};
  if (!DATE_RE.test(worker.compatibilityDate ?? "")) {
    throw new Error(`${file}: worker.compatibilityDate must be YYYY-MM-DD`);
  }
  const quotas = worker.quotas ?? {};
  for (const [key, value] of Object.entries(quotas)) {
    if (!(key in PLATFORM_QUOTAS)) throw new Error(`${file}: unknown quota ${key}`);
    if (!Number.isInteger(value) || value < 0) {
      throw new Error(`${file}: quota ${key} must be a non-negative integer`);
    }
  }
  return doc;
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function checkUrl(value) {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && Boolean(url.hostname);
  } catch {
    return false;
  }
}

/**
 * Validate one case document. `dirName` is the case directory name and must
 * equal `id`, so a renamed copy cannot silently claim another advisory.
 */
export function validateCase(doc, dirName, dir) {
  const errors = [];
  if (!isPlainObject(doc)) return { ok: false, errors: ["case.json is not an object"] };
  if (doc.schemaVersion !== CASE_SCHEMA_VERSION) {
    errors.push(`schemaVersion must be ${CASE_SCHEMA_VERSION}`);
  }
  if (typeof doc.id !== "string" || !ID_RE.test(doc.id)) {
    errors.push("id must be lower-kebab-case ([a-z0-9-])");
  } else if (dirName !== undefined && doc.id !== dirName) {
    errors.push(`id ${doc.id} does not match directory ${dirName}`);
  }
  if (typeof doc.title !== "string" || !doc.title.trim()) errors.push("title is required");

  const advisory = doc.advisory;
  if (!isPlainObject(advisory)) {
    errors.push("advisory is required");
  } else {
    if (!Array.isArray(advisory.identifiers) || !advisory.identifiers.length) {
      errors.push("advisory.identifiers must name at least one CVE/GHSA id");
    } else if (advisory.identifiers.some((v) => typeof v !== "string" || !v.trim())) {
      errors.push("advisory.identifiers must be non-empty strings");
    }
    if (!checkUrl(advisory.source)) {
      errors.push("advisory.source must be an https URL with the upstream advisory or regression test");
    }
    if (advisory.reproduction !== undefined && !checkUrl(advisory.reproduction)) {
      errors.push("advisory.reproduction must be an https URL when present");
    }
    if (typeof advisory.affected !== "string" || !advisory.affected.trim()) {
      errors.push("advisory.affected must name the affected versions");
    }
    if (typeof advisory.fixed !== "string" || !advisory.fixed.trim()) {
      errors.push("advisory.fixed must name the first fixed version");
    }
    if (!COMPONENTS.has(advisory.component)) {
      errors.push(`advisory.component must be one of ${[...COMPONENTS].join(", ")}`);
    }
  }

  if (doc.compatibilityDate !== undefined && !DATE_RE.test(String(doc.compatibilityDate))) {
    errors.push("compatibilityDate must be YYYY-MM-DD");
  }
  if (doc.compatibilityFlags !== undefined) {
    if (
      !Array.isArray(doc.compatibilityFlags) ||
      doc.compatibilityFlags.some((f) => typeof f !== "string" || !FLAG_RE.test(f))
    ) {
      errors.push("compatibilityFlags must be a string array of flag names");
    }
  }
  if (doc.quotas !== undefined) {
    if (!isPlainObject(doc.quotas)) {
      errors.push("quotas must be an object");
    } else {
      for (const [key, value] of Object.entries(doc.quotas)) {
        if (!(key in PLATFORM_QUOTAS)) errors.push(`unknown quota ${key}`);
        else if (!Number.isInteger(value) || value < 0) {
          errors.push(`quota ${key} must be a non-negative integer`);
        }
      }
    }
  }

  const modules = doc.modules ?? [{ name: "worker.js", type: "esModule" }];
  if (!Array.isArray(modules) || !modules.length) {
    errors.push("modules must be a non-empty array");
  } else {
    const seen = new Set();
    for (const mod of modules) {
      if (!isPlainObject(mod) || typeof mod.name !== "string" || !MODULE_NAME_RE.test(mod.name)) {
        errors.push("module name must be a relative path of [A-Za-z0-9._/-]");
        continue;
      }
      if (mod.name.startsWith("/") || mod.name.split("/").includes("..")) {
        errors.push(`module ${mod.name} must stay inside the case directory`);
      }
      if (seen.has(mod.name)) errors.push(`duplicate module ${mod.name}`);
      seen.add(mod.name);
      if (!MODULE_TYPES.has(mod.type)) {
        errors.push(`module ${mod.name} has unsupported type ${mod.type}`);
      }
      if (dir && !fs.existsSync(path.join(dir, mod.name))) {
        errors.push(`module ${mod.name} is missing from the case directory`);
      }
    }
    if (!modules.some((m) => m.type === "esModule")) {
      errors.push("at least one esModule is required (the worker entrypoint)");
    }
  }

  if (doc.timeoutMs !== undefined && (!Number.isInteger(doc.timeoutMs) || doc.timeoutMs < 1000)) {
    errors.push("timeoutMs must be an integer >= 1000");
  }
  if (doc.postcondition !== undefined && doc.postcondition !== "alive") {
    errors.push('postcondition must be "alive" when present');
  }
  if (doc.platforms !== undefined) {
    if (
      !Array.isArray(doc.platforms) ||
      doc.platforms.some((p) => typeof p !== "string" || !/^[a-z0-9]+-[a-z0-9]+$/.test(p))
    ) {
      errors.push("platforms must be an array of <os>-<arch> values");
    }
  }

  if (!Array.isArray(doc.steps) || !doc.steps.length) {
    errors.push("steps must be a non-empty array");
  } else {
    doc.steps.forEach((step, i) => {
      if (!isPlainObject(step)) {
        errors.push(`steps[${i}] must be an object`);
        return;
      }
      if (typeof step.name !== "string" || !step.name.trim()) {
        errors.push(`steps[${i}].name is required`);
      }
      const hasRequest = isPlainObject(step.request);
      const hasScript = typeof step.script === "string";
      if (hasRequest === hasScript) {
        errors.push(`steps[${i}] must have exactly one of request or script`);
      }
      if (hasScript) {
        if (!MODULE_NAME_RE.test(step.script) || step.script.startsWith("/") || step.script.split("/").includes("..")) {
          errors.push(`steps[${i}].script must be a relative module path`);
        } else if (dir && !fs.existsSync(path.join(dir, step.script))) {
          errors.push(`steps[${i}].script ${step.script} is missing`);
        }
      }
      if (!isPlainObject(step.expect) || !Object.keys(step.expect).length) {
        errors.push(`steps[${i}].expect must assert at least one outcome`);
      } else {
        errors.push(...validateExpect(step.expect, `steps[${i}].expect`));
      }
      if (hasRequest) {
        if (
          step.request.method !== undefined &&
          (typeof step.request.method !== "string" || !/^[A-Z]+$/.test(step.request.method))
        ) {
          errors.push(`steps[${i}].request.method must be upper-case`);
        }
        if (typeof step.request.path !== "string" || !step.request.path.startsWith("/")) {
          errors.push(`steps[${i}].request.path must start with /`);
        } else if (step.request.path.startsWith("//")) {
          errors.push(`steps[${i}].request.path must not be protocol-relative`);
        }
        if (step.request.headers !== undefined && !isPlainObject(step.request.headers)) {
          errors.push(`steps[${i}].request.headers must be an object`);
        }
      }
    });
  }

  return { ok: errors.length === 0, errors };
}

function validateExpect(expect, where) {
  const errors = [];
  if (expect.status !== undefined) {
    const ok = Array.isArray(expect.status)
      ? expect.status.length > 0 && expect.status.every((s) => Number.isInteger(s))
      : Number.isInteger(expect.status);
    if (!ok) errors.push(`${where}.status must be an integer or integer array`);
  }
  for (const key of ["body", "bodyContains"]) {
    if (expect[key] !== undefined && typeof expect[key] !== "string") {
      errors.push(`${where}.${key} must be a string`);
    }
  }
  if (expect.bodyMatches !== undefined) {
    if (typeof expect.bodyMatches !== "string") errors.push(`${where}.bodyMatches must be a regex string`);
    else {
      try {
        new RegExp(expect.bodyMatches);
      } catch {
        errors.push(`${where}.bodyMatches is not a valid regex`);
      }
    }
  }
  if (expect.json !== undefined && !isPlainObject(expect.json)) {
    errors.push(`${where}.json must be an object`);
  }
  return errors;
}

/** Load and validate every case directory. Returns entries plus a global
 * error list; `ok: false` entries stay in the result so `main` can report all
 * of them at once. */
export function loadCases(casesDir = CASES_DIR) {
  if (!fs.existsSync(casesDir)) return [];
  const entries = [];
  for (const name of fs.readdirSync(casesDir).sort()) {
    const dir = path.join(casesDir, name);
    if (!fs.statSync(dir).isDirectory()) continue;
    const caseFile = path.join(dir, "case.json");
    if (!fs.existsSync(caseFile)) {
      entries.push({ id: name, dir, ok: false, errors: ["case.json is missing"] });
      continue;
    }
    let doc;
    try {
      doc = readJson(caseFile);
    } catch (e) {
      entries.push({ id: name, dir, ok: false, errors: [`case.json is not valid JSON: ${e.message}`] });
      continue;
    }
    const verdict = validateCase(doc, name, dir);
    entries.push({ id: doc.id ?? name, dir, doc, ok: verdict.ok, errors: verdict.errors });
  }
  return entries;
}

// -- config rendering --------------------------------------------------

function q(value) {
  const text = String(value);
  if (/[\u0000-\u001f\u007f]/.test(text)) {
    throw new Error(`control character in capnp value ${JSON.stringify(text)}`);
  }
  return JSON.stringify(text);
}

/** The `limits` dimensions production emits for `quotas`, in the same
 * order and with the same "platform default means not declared" rule as
 * `of-config::capnp::emit_worker_limits`. */
export function quotaDims(quotas) {
  const dims = [];
  const add = (key, name) => {
    const value = quotas[key];
    if (Number.isInteger(value) && value > 0 && value !== PLATFORM_QUOTAS[key]) {
      dims.push(`${name} = ${value}`);
    }
  };
  add("cpuMs", "cpuMs");
  add("memoryMb", "memoryMb");
  add("subrequests", "subRequests");
  add("outboundConnections", "outboundConnections");
  return dims;
}

/** Render one case's workerd config. The sandbox policy comes from
 * `sandbox.json`; the case only chooses its compatibility date/flags,
 * module list and quotas. */
export function renderConfig(entry, { port, sandbox }) {
  const doc = entry.doc;
  const service = `case-${doc.id}`;
  const modules = doc.modules ?? [{ name: "worker.js", type: "esModule" }];
  const date = doc.compatibilityDate ?? sandbox.worker.compatibilityDate;
  const flags = doc.compatibilityFlags ?? sandbox.worker.compatibilityFlags ?? [];
  const quotas = { ...sandbox.worker.quotas, ...(doc.quotas ?? {}) };
  const limits = quotaDims(quotas);
  const network = sandbox.network;

  const text =
    `using Workerd = import "/workerd/workerd.capnp";\n` +
    `const config :Workerd.Config = (\n` +
    `  services = [\n` +
    `    (name = ${q(network.service)}, network = (\n` +
    `      allow = [${network.allow.map(q).join(", ")}],\n` +
    `      deny = [${network.deny.map(q).join(", ")}],\n` +
    `      tlsOptions = (trustBrowserCas = ${network.trustBrowserCas ? "true" : "false"}),\n` +
    `    )),\n` +
    `    (name = ${q(service)}, worker = (\n` +
    `      compatibilityDate = ${q(date)},\n` +
    (flags.length ? `      compatibilityFlags = [${flags.map(q).join(", ")}],\n` : "") +
    `      modules = [\n` +
    modules.map((m) => `        (name = ${q(m.name)}, ${m.type} = embed ${q(m.name)}),\n`).join("") +
    `      ],\n` +
    `      globalOutbound = (name = ${q(network.service)}),\n` +
    (limits.length ? `      limits = (${limits.join(", ")}),\n` : "") +
    `    )),\n` +
    `  ],\n` +
    `  sockets = [(name = "http", address = ${q(`127.0.0.1:${port}`)}, service = ${q(service)})],\n` +
    `);\n`;

  return { ok: true, text, service, quotas };
}

// -- process sandbox ---------------------------------------------------

/** POSIX resource limits for the child. `cpuSeconds` bounds a CPU spin,
 * `fileSizeBlocks` bounds file growth (512-byte blocks) and `openFiles`
 * bounds descriptor exhaustion. No `ulimit -v`: tcmalloc reserves tens of
 * GB of virtual address space on the pinned runtime. */
export function limitedCommand(workerd, workerdArgs, { timeoutMs, platform = process.platform }) {
  if (platform === "win32") return { cmd: workerd, args: workerdArgs, limited: false };
  const cpuSeconds = Math.max(30, Math.ceil(timeoutMs / 1000) * 2);
  const script = [
    "ulimit -c 0",
    "ulimit -f 262144",
    "ulimit -n 512",
    `ulimit -t ${cpuSeconds}`,
    'exec "$0" "$@"',
  ].join("; ");
  return { cmd: "/bin/sh", args: ["-c", script, workerd, ...workerdArgs], limited: true };
}

/** Strip the case's temporary directory from child output before it reaches
 * a report: logs are useful, local paths are not. */
export function scrub(text, tmpDir) {
  let out = String(text ?? "");
  if (tmpDir) out = out.split(tmpDir).join("<case-tmp>");
  return out.length > 8192 ? out.slice(-8192) : out;
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

function waitForPort(port, timeoutMs, exited) {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve, reject) => {
    const attempt = () => {
      if (exited()) return reject(new Error("workerd exited before it listened"));
      const sock = net.connect(port, "127.0.0.1");
      sock.setTimeout(500);
      sock.once("connect", () => {
        sock.destroy();
        resolve();
      });
      const retry = () => {
        sock.destroy();
        if (Date.now() > deadline) reject(new Error(`workerd did not listen on :${port}`));
        else setTimeout(attempt, 100);
      };
      sock.once("error", retry);
      sock.once("timeout", retry);
    };
    attempt();
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function withTimeout(promise, ms, what) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`${what} timed out after ${ms} ms`)), ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

async function stopProcess(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  try {
    process.kill(-child.pid, "SIGTERM");
  } catch {
    try {
      child.kill("SIGTERM");
    } catch {
      /* already gone */
    }
  }
  const exited = new Promise((resolve) => child.once("exit", resolve));
  const timer = setTimeout(() => {
    try {
      process.kill(-child.pid, "SIGKILL");
    } catch {
      try {
        child.kill("SIGKILL");
      } catch {
        /* already gone */
      }
    }
  }, 2000);
  await Promise.race([exited, sleep(4000)]);
  clearTimeout(timer);
}

// -- expectations ------------------------------------------------------

function isSubset(expected, actual) {
  if (Array.isArray(expected)) {
    if (!Array.isArray(actual) || actual.length !== expected.length) return false;
    return expected.every((value, i) => isSubset(value, actual[i]));
  }
  if (isPlainObject(expected)) {
    if (!isPlainObject(actual)) return false;
    return Object.entries(expected).every(([key, value]) => isSubset(value, actual[key]));
  }
  return Object.is(expected, actual);
}

/** Evaluate a step's `expect` block against `{status, headers, body}`.
 * Returns human-readable failures, never throws. */
export function expectationFailures(actual, expect) {
  const failures = [];
  if (expect.status !== undefined) {
    const wanted = Array.isArray(expect.status) ? expect.status : [expect.status];
    if (!wanted.includes(actual.status)) {
      failures.push(`status ${actual.status}, expected ${wanted.join(" or ")}`);
    }
  }
  if (expect.body !== undefined && actual.body !== expect.body) {
    failures.push(`body ${JSON.stringify(actual.body)}, expected ${JSON.stringify(expect.body)}`);
  }
  if (expect.bodyContains !== undefined && !String(actual.body ?? "").includes(expect.bodyContains)) {
    failures.push(`body does not contain ${JSON.stringify(expect.bodyContains)}`);
  }
  if (expect.bodyMatches !== undefined) {
    const re = new RegExp(expect.bodyMatches);
    if (!re.test(String(actual.body ?? ""))) {
      failures.push(`body does not match ${JSON.stringify(expect.bodyMatches)}`);
    }
  }
  if (expect.json !== undefined) {
    let parsed;
    try {
      parsed = JSON.parse(String(actual.body ?? ""));
    } catch {
      failures.push("body is not JSON");
    }
    if (parsed !== undefined && !isSubset(expect.json, parsed)) {
      failures.push(`JSON body does not contain ${JSON.stringify(expect.json)}`);
    }
  }
  return failures;
}

function headersObject(headers) {
  const out = {};
  for (const [key, value] of headers) out[key.toLowerCase()] = value;
  return out;
}

async function httpRequest(baseUrl, request, timeoutMs) {
  const init = {
    method: request.method ?? "GET",
    headers: request.headers ?? {},
    signal: AbortSignal.timeout(timeoutMs),
    redirect: "manual",
  };
  if (typeof request.body === "string") init.body = request.body;
  else if (typeof request.bodyBase64 === "string") init.body = Buffer.from(request.bodyBase64, "base64");
  const res = await fetch(new URL(request.path, baseUrl), init);
  return { status: res.status, headers: headersObject(res.headers), body: await res.text() };
}

function caseScriptContext(baseUrl, port, timeoutMs) {
  return {
    baseUrl,
    host: "127.0.0.1",
    port,
    timeoutMs,
    sleep,
    http: (request) => httpRequest(baseUrl, request, timeoutMs),
  };
}

async function runScriptStep(entry, step, ctx) {
  const mod = await import(pathToFileURL(path.join(entry.dir, step.script)).href);
  if (typeof mod.run !== "function") {
    throw new Error(`${step.script} must export an async run(ctx) function`);
  }
  const actual = await withTimeout(mod.run(ctx), ctx.timeoutMs, `step ${step.name}`);
  if (!isPlainObject(actual) || !Number.isInteger(actual.status)) {
    throw new Error(`${step.script} run() must return {status, body?}`);
  }
  return {
    status: actual.status,
    headers: actual.headers ?? {},
    body: actual.body === undefined ? "" : String(actual.body),
  };
}

async function checkAlive(baseUrl) {
  const res = await fetch(new URL("/health", baseUrl), {
    signal: AbortSignal.timeout(5000),
  });
  const body = await res.text();
  if (res.status !== 200 || body !== "ok") {
    throw new Error(`health probe answered ${res.status} ${JSON.stringify(body.slice(0, 120))}`);
  }
}

// -- one case ----------------------------------------------------------

/**
 * Run one case. Always resolves to a result record; a crash, hang, assertion
 * failure or startup failure is a `failed` case with a reason. `sandbox` is
 * loaded by the caller so validation errors surface before any process runs.
 */
export async function runCase(entry, opts) {
  const {
    workerdBin,
    sandbox,
    timeoutMs: defaultTimeoutMs = 30_000,
    readyTimeoutMs = 15_000,
    keepTmp = false,
    log = () => {},
  } = opts;
  const started = Date.now();
  const doc = entry.doc;
  const timeoutMs = doc.timeoutMs ?? defaultTimeoutMs;
  const result = {
    id: entry.id,
    title: doc.title,
    advisory: doc.advisory,
    status: "failed",
    steps: [],
  };
  if (doc.platforms && !doc.platforms.includes(`${process.platform}-${process.arch}`)) {
    return {
      ...result,
      status: "skipped",
      reason: `case is scoped to ${doc.platforms.join(", ")}; this host is ${process.platform}-${process.arch}`,
    };
  }

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `of-security-${entry.id}-`));
  let child;
  let exited = null;
  let stderr = "";
  try {
    for (const mod of doc.modules ?? [{ name: "worker.js", type: "esModule" }]) {
      fs.mkdirSync(path.dirname(path.join(tmp, mod.name)), { recursive: true });
      fs.copyFileSync(path.join(entry.dir, mod.name), path.join(tmp, mod.name));
    }
    const port = await freePort();
    const rendered = renderConfig(entry, { port, sandbox });
    const configPath = path.join(tmp, "config.capnp");
    fs.writeFileSync(configPath, rendered.text);

    const limited = limitedCommand(workerdBin, ["serve", configPath], { timeoutMs });
    child = spawn(limited.cmd, limited.args, {
      cwd: tmp,
      detached: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    child.on("exit", (code, signal) => {
      exited = { code, signal };
    });
    child.on("error", (error) => {
      exited = { error: error.message };
    });
    const collect = (chunk) => {
      stderr = scrub(`${stderr}${chunk}`, tmp).slice(-8192);
    };
    child.stdout.on("data", collect);
    child.stderr.on("data", collect);

    try {
      await waitForPort(port, readyTimeoutMs, () => exited !== null);
      const baseUrl = `http://127.0.0.1:${port}`;
      await checkAlive(baseUrl);
      log(`  ${entry.id}: workerd on :${port}`);

      const deadline = started + timeoutMs;
      for (const step of doc.steps) {
        const record = { name: step.name, status: "passed" };
        let actual;
        try {
          const remaining = deadline - Date.now();
          if (remaining <= 0) throw new Error(`case budget of ${timeoutMs} ms exhausted`);
          if (step.script) {
            actual = await runScriptStep(entry, step, caseScriptContext(baseUrl, port, remaining));
          } else {
            actual = await httpRequest(baseUrl, step.request, remaining);
          }
        } catch (e) {
          record.status = "failed";
          record.failures = [e.message];
        }
        if (actual) {
          const failures = expectationFailures(actual, step.expect);
          record.actual = {
            status: actual.status,
            body: String(actual.body ?? "").slice(0, 500),
          };
          if (failures.length) {
            record.status = "failed";
            record.failures = failures;
          }
        }
        if (exited) {
          record.status = "failed";
          record.failures = [...(record.failures ?? []), `workerd exited (${describeExit(exited)})`];
        }
        result.steps.push(record);
        if (record.status !== "passed") break;
      }

      if (result.steps.every((s) => s.status === "passed")) {
        if (doc.postcondition !== undefined && doc.postcondition !== "alive") {
          throw new Error(`unknown postcondition ${doc.postcondition}`);
        }
        await checkAlive(baseUrl);
        result.status = "passed";
      } else {
        result.reason = result.steps.find((s) => s.failures)?.failures?.join("; ") ?? "step failed";
      }
    } catch (e) {
      result.reason = e.message;
    }

    if (exited && result.status !== "passed") {
      result.reason = `${result.reason ?? "case failed"}; workerd exited (${describeExit(exited)})`;
    }
    if (result.status !== "passed" && stderr) result.workerdLog = stderr;
  } catch (e) {
    result.reason = e.message;
  } finally {
    await stopProcess(child);
    if (!keepTmp) fs.rmSync(tmp, { recursive: true, force: true });
    else log(`  kept ${tmp}`);
  }
  result.durationMs = Date.now() - started;
  return result;
}

function describeExit(exited) {
  if (exited.error) return `spawn error: ${exited.error}`;
  if (exited.signal) return `signal ${exited.signal}`;
  return `code ${exited.code}`;
}

// -- report ------------------------------------------------------------

export function renderMarkdown(report) {
  const lines = [
    "# Runtime CVE regression report",
    "",
    `- workerd: \`${report.workerd.version}\``,
    `- generated: ${report.generatedAt}`,
    `- cases: ${report.cases.length} (${report.cases.filter((c) => c.status === "passed").length} passed, ` +
      `${report.cases.filter((c) => c.status === "failed").length} failed, ` +
      `${report.cases.filter((c) => c.status === "skipped").length} skipped)`,
    "",
    "| case | component | identifiers | status |",
    "| --- | --- | --- | --- |",
  ];
  for (const c of report.cases) {
    lines.push(
      `| ${c.id} | ${c.advisory?.component ?? ""} | ${(c.advisory?.identifiers ?? []).join(", ")} | ${c.status} |`,
    );
  }
  const failed = report.cases.filter((c) => c.status === "failed");
  if (failed.length) {
    lines.push("", "## Failures", "");
    for (const c of failed) {
      lines.push(`### ${c.id}`, "", c.reason ?? "failed", "");
      for (const step of c.steps ?? []) {
        if (step.status === "failed") {
          lines.push(`- \`${step.name}\`: ${(step.failures ?? []).join("; ")}`);
        }
      }
      if (c.workerdLog) {
        lines.push("", "```", c.workerdLog.slice(-2000), "```");
      }
      lines.push("");
    }
  }
  return lines.join("\n");
}

const USAGE = `usage: node conformance/security/run.mjs --workerd <bin> [options]

Replay published workerd/V8 vulnerability reproductions against the pinned
runtime.

  --workerd <path>       workerd binary to test [required for a run]
  --only <regex>         run only case ids matching the regex
  --timeout <ms>         per-case budget when the case does not set one (30000)
  --ready-timeout <ms>   workerd startup budget (15000)
  --results <dir>        report directory (conformance/results)
  --keep-tmp             keep each case's temporary directory
  --fail-on-skip         exit 1 when a case is skipped
  --list                 print the case metadata and exit
  --validate             validate case manifests and exit
  -h, --help             show this help
`;

function parseArgs(argv) {
  const opts = {
    timeoutMs: 30_000,
    readyTimeoutMs: 15_000,
    resultsDir: path.join(HERE, "..", "results"),
    keepTmp: false,
    failOnSkip: false,
    list: false,
    validate: false,
    only: null,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const value = () => {
      if (i + 1 >= argv.length) throw new Error(`${arg} needs a value`);
      return argv[++i];
    };
    switch (arg) {
      case "--workerd": opts.workerd = value(); break;
      case "--only": opts.only = new RegExp(value()); break;
      case "--timeout": opts.timeoutMs = Number(value()); break;
      case "--ready-timeout": opts.readyTimeoutMs = Number(value()); break;
      case "--results": opts.resultsDir = value(); break;
      case "--keep-tmp": opts.keepTmp = true; break;
      case "--fail-on-skip": opts.failOnSkip = true; break;
      case "--list": opts.list = true; break;
      case "--validate": opts.validate = true; break;
      case "-h": case "--help": opts.help = true; break;
      default: throw new Error(`unknown flag: ${arg}`);
    }
  }
  return opts;
}

function workerdVersion(workerdBin) {
  return new Promise((resolve) => {
    const child = spawn(workerdBin, ["--version"], { stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    child.stdout.on("data", (b) => (out += b.toString()));
    child.stderr.on("data", (b) => (out += b.toString()));
    child.on("exit", () => resolve(out.trim() || "unknown"));
    child.on("error", () => resolve("unknown"));
  });
}

export async function main(argv, { log = console.log, errlog = console.error } = {}) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (e) {
    errlog(`${e.message}\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    log(USAGE);
    return 0;
  }

  let sandbox;
  let entries;
  try {
    sandbox = loadSandbox();
    entries = loadCases();
  } catch (e) {
    errlog(e.message);
    return 2;
  }
  const bad = entries.filter((e) => !e.ok);
  for (const e of bad) for (const message of e.errors) errlog(`case ${e.id}: ${message}`);
  if (bad.length) return 2;

  const wanted = opts.only ? entries.filter((e) => opts.only.test(e.id)) : entries;
  if (!wanted.length) {
    errlog("no cases matched --only");
    return 2;
  }

  if (opts.validate) {
    log(`security: ${wanted.length} case(s) valid`);
    return 0;
  }
  if (opts.list) {
    for (const e of wanted) {
      const a = e.doc.advisory;
      log(
        `${e.doc.id}\t${a.component}\t${a.identifiers.join(",")}\t${a.affected} -> ${a.fixed}\t${a.source}`,
      );
    }
    return 0;
  }
  if (!opts.workerd) {
    errlog(`--workerd is required\n${USAGE}`);
    return 2;
  }
  if (!fs.existsSync(opts.workerd)) {
    errlog(`workerd not found: ${opts.workerd}`);
    return 2;
  }

  const version = await workerdVersion(opts.workerd);
  log(`security: ${wanted.length} case(s), workerd=${version}`);
  const results = [];
  for (const entry of wanted) {
    const r = await runCase(entry, {
      workerdBin: opts.workerd,
      sandbox,
      timeoutMs: opts.timeoutMs,
      readyTimeoutMs: opts.readyTimeoutMs,
      keepTmp: opts.keepTmp,
      log,
    });
    const mark = r.status === "passed" ? "PASS" : r.status === "failed" ? "FAIL" : "SKIP";
    log(`${mark} ${r.id}${r.reason ? ` (${r.reason.split("\n")[0]})` : ""}`);
    results.push(r);
  }

  const report = {
    schemaVersion: SCHEMA_VERSION,
    generatedAt: new Date().toISOString(),
    workerd: { version },
    cases: results,
  };
  fs.mkdirSync(opts.resultsDir, { recursive: true });
  fs.writeFileSync(path.join(opts.resultsDir, "security.json"), `${JSON.stringify(report, null, 2)}\n`);
  fs.writeFileSync(path.join(opts.resultsDir, "security.md"), `${renderMarkdown(report)}\n`);
  log(`report: ${path.join(opts.resultsDir, "security.json")}`);

  const failed = results.filter((r) => r.status === "failed");
  const skipped = results.filter((r) => r.status === "skipped");
  if (failed.length) return 1;
  if (opts.failOnSkip && skipped.length) return 1;
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (error) => {
      console.error(`security: ${error.message}`);
      process.exitCode = 2;
    },
  );
}
