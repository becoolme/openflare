// @openflare/test-server — a programmatic test server backed by
// `of dev --test` (see docs/testing.md in the repository).
//
// createTestServer() spawns the real OpenFlare stack (host +
// provider + sql + workerd) non-interactively, waits for its single
// machine-readable ready line on stdout, and then captures worker
// logs (JSON lines on the same stdout) for assertions. reset()
// wipes the dedicated state root and restarts the stack, so every
// test starts from the original worker options with empty storage.

import { spawn } from "node:child_process";
import { mkdir, mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { createInterface } from "node:readline";

const DEFAULT_READY_TIMEOUT_MS = 120_000;
const DEFAULT_CLOSE_TIMEOUT_MS = 10_000;
const MAX_LOG_RECORDS = 10_000;
const MAX_STDERR_LINES = 200;
const MAX_NOISE_LINES = 100;

function isPlainRecord(v) {
  return v != null && typeof v === "object" && !Array.isArray(v);
}

function normalizeWorker(spec, index, cwd) {
  if (!isPlainRecord(spec)) {
    throw new TypeError(`workers[${index}] must be an object`);
  }
  if (spec.bindings != null) {
    const empty = Array.isArray(spec.bindings)
      ? spec.bindings.length === 0
      : isPlainRecord(spec.bindings) && Object.keys(spec.bindings).length === 0;
    if (!empty) {
      throw new Error(
        "createTestServer: binding replacement is not supported yet; " +
          "declare bindings in the worker config instead (see docs/testing.md)",
      );
    }
  }
  let projectDir = spec.projectDir != null ? resolve(spec.projectDir) : null;
  if (projectDir == null && spec.configPath != null) {
    projectDir = dirname(resolve(spec.configPath));
  }
  if (projectDir == null) {
    projectDir = cwd;
  }
  let vars = {};
  if (spec.vars != null) {
    if (!isPlainRecord(spec.vars)) {
      throw new TypeError(`workers[${index}].vars must be an object`);
    }
    for (const [k, v] of Object.entries(spec.vars)) {
      if (k === "") {
        throw new TypeError(`workers[${index}].vars keys must be non-empty`);
      }
      vars[k] = String(v);
    }
  }
  if (spec.env != null && typeof spec.env !== "string") {
    throw new TypeError(`workers[${index}].env must be a string (wrangler environment name)`);
  }
  return { projectDir, env: spec.env ?? null, vars, configPath: spec.configPath ?? null };
}

function normalizeOptions(options) {
  if (options == null) options = {};
  if (!isPlainRecord(options)) {
    throw new TypeError("createTestServer(options) expects an object");
  }
  let specs;
  if (options.workers != null) {
    if (!Array.isArray(options.workers) || options.workers.length === 0) {
      throw new TypeError("createTestServer: workers must be a non-empty array");
    }
    specs = options.workers;
  } else if (options.projectDir != null || options.configPath != null) {
    // Shorthand for a single worker.
    specs = [
      {
        projectDir: options.projectDir,
        configPath: options.configPath,
        env: options.env,
        vars: options.vars,
        bindings: options.bindings,
      },
    ];
  } else {
    specs = [{}];
  }
  if (specs.length > 1) {
    throw new Error(
      "createTestServer: multi-worker setups are not supported yet; " +
        "pass exactly one worker (see docs/testing.md)",
    );
  }
  const worker = normalizeWorker(specs[0], 0, process.cwd());
  const ofBin = options.ofBin ?? process.env.OF_BIN ?? "of";
  if (typeof ofBin !== "string" || ofBin === "") {
    throw new TypeError("createTestServer: ofBin must be a non-empty string");
  }
  const devArgs = options.devArgs ?? [];
  if (!Array.isArray(devArgs) || devArgs.some((a) => typeof a !== "string")) {
    throw new TypeError("createTestServer: devArgs must be an array of strings");
  }
  return {
    worker,
    ofBin,
    devArgs,
    stateRoot: options.stateRoot != null ? resolve(options.stateRoot) : null,
    readyTimeoutMs: options.readyTimeoutMs ?? DEFAULT_READY_TIMEOUT_MS,
    closeTimeoutMs: options.closeTimeoutMs ?? DEFAULT_CLOSE_TIMEOUT_MS,
    processEnv: options.processEnv ?? null,
  };
}

// Refuse to wipe a directory that cannot be a dedicated test state
// root. The owned mkdtemp root and an explicit stateRoot both pass;
// `/`, the temp dir itself, and the process cwd never do.
function assertSafeStateRoot(root) {
  const resolved = resolve(root);
  if (
    resolved === "/" ||
    resolved === resolve(tmpdir()) ||
    resolved === process.cwd()
  ) {
    throw new Error(
      `createTestServer: refusing to use ${resolved} as a test state root; ` +
        "pass a dedicated empty directory",
    );
  }
  return resolved;
}

async function wipeStateRoot(root) {
  const resolved = assertSafeStateRoot(root);
  let entries = [];
  try {
    entries = await readdir(resolved);
  } catch (e) {
    if (e && e.code === "ENOENT") {
      await mkdir(resolved, { recursive: true });
      return;
    }
    throw e;
  }
  for (const entry of entries) {
    await rm(join(resolved, entry), { recursive: true, force: true });
  }
}

function signalGroup(child, signal) {
  // Children spawn detached (their own process group) so close()
  // can stop the whole stack even if `of` itself wedges.
  if (child.pid != null) {
    try {
      process.kill(-child.pid, signal);
      return;
    } catch {
      // Fall through to signalling the child directly.
    }
  }
  try {
    child.kill(signal);
  } catch {
    // Already gone.
  }
}

function rewriteOrigin(urlLike, baseUrl) {
  const u = new URL(urlLike, `${baseUrl}/`);
  return new URL(u.pathname + u.search + u.hash, baseUrl);
}

/**
 * Create a test server for one worker. See docs/testing.md for the
 * migration table from the upstream test-server APIs.
 */
export function createTestServer(options = {}) {
  const opts = normalizeOptions(options);

  let child = null;
  let readyInfo = null;
  let stateRootDir = opts.stateRoot;
  let ownedRoot = false;
  let listenPromise = null;
  const logs = [];
  const stderrLines = [];
  const noiseLines = [];

  function stderrTail() {
    return stderrLines.join("\n");
  }

  async function stopChild() {
    const current = child;
    child = null;
    readyInfo = null;
    if (current == null || current.exitCode !== null) {
      return;
    }
    const exited = new Promise((res) => current.once("exit", res));
    signalGroup(current, "SIGTERM");
    // The child handle keeps the loop alive while we wait, so the
    // grace timers can be unref'd and never delay process exit.
    const grace = (ms) =>
      new Promise((res) => {
        const t = setTimeout(() => res(false), ms);
        t.unref?.();
      });
    const graceful = await Promise.race([exited.then(() => true), grace(opts.closeTimeoutMs)]);
    if (!graceful) {
      signalGroup(current, "SIGKILL");
      await Promise.race([exited, grace(5_000)]);
    }
  }

  // Stop the child (if any) and settle a still-pending listen() —
  // the exit handler rejects the startup promise, which is a no-op
  // once ready has resolved it (settle() guards on `settled`).
  async function stopAndSettle() {
    const pending = listenPromise;
    await stopChild();
    if (pending != null) {
      await pending.catch(() => {});
    }
  }

  async function start() {
    if (stateRootDir == null) {
      stateRootDir = await mkdtemp(join(tmpdir(), "of-test-server-"));
      ownedRoot = true;
    }
    assertSafeStateRoot(stateRootDir);
    const args = ["dev", "--test", opts.worker.projectDir, "--root", stateRootDir];
    if (opts.worker.env != null) {
      args.push("--env", opts.worker.env);
    }
    for (const [k, v] of Object.entries(opts.worker.vars)) {
      args.push("--var", `${k}=${v}`);
    }
    args.push(...opts.devArgs);

    const proc = spawn(opts.ofBin, args, {
      cwd: opts.worker.projectDir,
      detached: true,
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, ...(opts.processEnv ?? {}) },
    });
    child = proc;

    let startup = null;
    const readyPromise = new Promise((res, rej) => {
      startup = { res, rej, settled: false };
    });
    const settle = (fn, value) => {
      if (startup && !startup.settled) {
        startup.settled = true;
        fn(value);
      }
    };

    const timer = setTimeout(() => {
      signalGroup(proc, "SIGKILL");
      settle(
        startup.rej,
        new Error(
          `createTestServer: timed out after ${opts.readyTimeoutMs}ms waiting for ` +
            `of dev --test to become ready\n${stderrTail()}`.trimEnd(),
        ),
      );
    }, opts.readyTimeoutMs);
    timer.unref?.();

    createInterface({ input: proc.stdout }).on("line", (line) => {
      if (line === "") return;
      let parsed = null;
      try {
        parsed = JSON.parse(line);
      } catch {
        parsed = null;
      }
      if (isPlainRecord(parsed) && parsed.ready === true) {
        if (typeof parsed.url !== "string" || !/^https?:\/\//.test(parsed.url)) {
          settle(
            startup.rej,
            new Error(`createTestServer: malformed ready line: ${line}`),
          );
          signalGroup(proc, "SIGKILL");
          return;
        }
        readyInfo = parsed;
        clearTimeout(timer);
        settle(startup.res, parsed);
        return;
      }
      if (isPlainRecord(parsed) && typeof parsed.message === "string") {
        logs.push(parsed);
        if (logs.length > MAX_LOG_RECORDS) {
          logs.splice(0, logs.length - MAX_LOG_RECORDS);
        }
        return;
      }
      // Anything else on stdout is tolerated (early records before
      // the ready line, stray tool output) and kept for debugging.
      noiseLines.push(line);
      if (noiseLines.length > MAX_NOISE_LINES) noiseLines.shift();
    });

    createInterface({ input: proc.stderr }).on("line", (line) => {
      stderrLines.push(line);
      if (stderrLines.length > MAX_STDERR_LINES) stderrLines.shift();
    });

    proc.on("error", (err) => {
      clearTimeout(timer);
      settle(
        startup.rej,
        new Error(
          `createTestServer: failed to start ${opts.ofBin}: ${err.message}\n${stderrTail()}`.trimEnd(),
        ),
      );
    });

    proc.on("exit", (code, signal) => {
      clearTimeout(timer);
      if (child === proc) child = null;
      readyInfo = null;
      // No-op when ready already settled the startup promise.
      settle(
        startup.rej,
        new Error(
          `createTestServer: of dev --test exited before ready ` +
            `(code ${code ?? "null"}${signal ? `, signal ${signal}` : ""})\n${stderrTail()}`.trimEnd(),
        ),
      );
    });

    try {
      return await readyPromise;
    } catch (e) {
      clearTimeout(timer);
      if (child === proc) child = null;
      throw e;
    }
  }

  async function listen() {
    if (readyInfo != null) return api;
    if (listenPromise == null) {
      listenPromise = start().finally(() => {
        listenPromise = null;
      });
    }
    await listenPromise;
    return api;
  }

  async function close() {
    await stopAndSettle();
    if (ownedRoot && stateRootDir != null) {
      const root = stateRootDir;
      stateRootDir = null;
      ownedRoot = false;
      assertSafeStateRoot(root);
      await rm(root, { recursive: true, force: true });
    }
  }

  async function reset() {
    if (child == null && readyInfo == null && listenPromise == null) {
      throw new Error("createTestServer: cannot reset a server that is not listening; call listen() first");
    }
    await stopAndSettle();
    if (stateRootDir != null) {
      await wipeStateRoot(stateRootDir);
    }
    logs.length = 0;
    noiseLines.length = 0;
    await listen();
    return api;
  }

  async function fetch(input, init) {
    if (readyInfo == null) {
      throw new Error("createTestServer: server is not listening; call listen() first");
    }
    const baseUrl = readyInfo.url.replace(/\/$/, "");
    if (typeof input === "string" || input instanceof URL) {
      return globalThis.fetch(rewriteOrigin(String(input), baseUrl), init);
    }
    if (input != null && typeof input === "object" && typeof input.url === "string") {
      // Request-shaped input: retarget onto this server's origin.
      let request = init != null ? new Request(input, init) : input;
      const target = rewriteOrigin(request.url, baseUrl);
      if (request.url !== target.href) {
        try {
          request = new Request(target, request);
        } catch {
          // A Request is not spreadable; rebuild from its parts.
          request = new Request(target, {
            method: request.method,
            headers: request.headers,
            body: request.body,
            redirect: request.redirect,
            signal: request.signal,
            duplex: "half",
          });
        }
      }
      return globalThis.fetch(request);
    }
    throw new TypeError("createTestServer: fetch expects a path string, URL, or Request");
  }

  function getLogs() {
    return [...logs];
  }

  function clearLogs() {
    logs.length = 0;
  }

  async function waitForLog(match, { timeoutMs = 10_000, pollMs = 25 } = {}) {
    const matches = (record) =>
      typeof match === "string"
        ? record.message.includes(match)
        : match(record);
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const found = logs.find(matches);
      if (found) return found;
      if (Date.now() >= deadline) {
        const tail = logs.slice(-20).map((r) => r.message).join("\n");
        throw new Error(
          `createTestServer: timed out after ${timeoutMs}ms waiting for a matching log record` +
            (tail ? `\nrecent logs:\n${tail}` : "\n(no logs captured)"),
        );
      }
      await new Promise((res) => setTimeout(res, pollMs));
    }
  }

  const api = {
    listen,
    close,
    reset,
    fetch,
    getLogs,
    clearLogs,
    waitForLog,
    get url() {
      return readyInfo?.url ?? null;
    },
    get baseUrl() {
      return readyInfo?.url ?? null;
    },
    get mgmt() {
      return readyInfo?.mgmt ?? null;
    },
    get root() {
      return stateRootDir;
    },
    get logs() {
      return logs;
    },
  };
  return api;
}

export default createTestServer;
