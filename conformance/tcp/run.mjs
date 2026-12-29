#!/usr/bin/env node
/**
 * conformance/tcp/run.mjs -- inbound TCP (`connect` handler) conformance.
 *
 * Cloudflare reaches a Worker's `connect(socket, env, ctx)` handler through
 * Spectrum, which the HTTP suite (`conformance/run.mjs`) cannot drive. Both
 * local tools accept wrangler's `connect` entries instead: `wrangler dev`
 * (the reference) and `of dev`. This runner starts each case under one or
 * both, opens raw TCP connections to the case's port and checks the bytes.
 *
 *   node conformance/tcp/run.mjs --of target/debug/of --workerd <bin>
 *   node conformance/tcp/run.mjs --wrangler conformance/cf-tooling/node_modules/.bin/wrangler
 *   node conformance/tcp/run.mjs --of ... --workerd ... --wrangler ... [--only tcp-echo]
 *
 * A case is `cases/<id>/` with `case.json`, `worker.js` and a
 * `wrangler.toml` whose `{{PORT}}` is replaced by a free port. Every target
 * named on the command line must produce the case's expected bytes; the exit
 * code is 1 when any step fails on any target.
 *
 * Step semantics, on one connection:
 *   1. for each `exchange` item, write `send`; when `reply` is given, the
 *      next bytes received must be exactly `reply` (read before any close);
 *   2. half-close the connection (FIN). No unexpected bytes may have
 *      arrived before this point;
 *   3. everything received until the server closes must equal `final`.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const CASE_SCHEMA_VERSION = 1;

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..", "..");
export const CASES_DIR = path.join(HERE, "cases");
const CASE_FILES = ["case.json", "worker.js", "wrangler.toml"];
const ID_RE = /^tcp-[a-z0-9-]+$/;

// ── case loading (pure, unit-tested) ───────────────────────────────

/** Validate one parsed case.json; returns the list of problems. */
export function validateCase(c, dirName) {
  const errors = [];
  if (!c || typeof c !== "object" || Array.isArray(c)) return ["case must be an object"];
  if (c.schemaVersion !== CASE_SCHEMA_VERSION) errors.push(`schemaVersion must be ${CASE_SCHEMA_VERSION}`);
  if (typeof c.id !== "string" || !ID_RE.test(c.id)) errors.push("id must match tcp-<slug>");
  else if (dirName !== undefined && c.id !== dirName) errors.push(`id ${c.id} does not match directory ${dirName}`);
  if (typeof c.title !== "string" || !c.title) errors.push("title is required");
  if (!Array.isArray(c.evidence) || c.evidence.length === 0) errors.push("evidence must cite at least one source");
  else if (c.evidence.some((e) => typeof e !== "string" || !/^https:\/\//.test(e))) errors.push("evidence entries must be https URLs");
  if (!Array.isArray(c.steps) || c.steps.length === 0) {
    errors.push("steps must be a non-empty array");
    return errors;
  }
  c.steps.forEach((s, i) => {
    const at = `steps[${i}]`;
    if (!s || typeof s !== "object") return errors.push(`${at} must be an object`);
    if (typeof s.name !== "string" || !s.name) errors.push(`${at}.name is required`);
    if (!Array.isArray(s.exchange)) errors.push(`${at}.exchange must be an array`);
    else
      s.exchange.forEach((x, j) => {
        if (!x || typeof x.send !== "string" || !x.send) errors.push(`${at}.exchange[${j}].send must be a non-empty string`);
        if (x && "reply" in x && (typeof x.reply !== "string" || !x.reply)) errors.push(`${at}.exchange[${j}].reply must be a non-empty string`);
        const extra = x && Object.keys(x).filter((k) => k !== "send" && k !== "reply");
        if (extra && extra.length) errors.push(`${at}.exchange[${j}] has unknown keys: ${extra.join(", ")}`);
      });
    if (typeof s.final !== "string") errors.push(`${at}.final must be a string`);
    const extra = Object.keys(s).filter((k) => !["name", "exchange", "final"].includes(k));
    if (extra.length) errors.push(`${at} has unknown keys: ${extra.join(", ")}`);
  });
  return errors;
}

/** Load and validate every case under `dir`; throws on the first bad case. */
export function loadCases(dir = CASES_DIR) {
  const cases = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    if (!ent.isDirectory()) continue;
    const caseDir = path.join(dir, ent.name);
    for (const f of CASE_FILES) {
      if (!fs.existsSync(path.join(caseDir, f))) throw new Error(`${ent.name}: missing ${f}`);
    }
    const c = JSON.parse(fs.readFileSync(path.join(caseDir, "case.json"), "utf8"));
    const errors = validateCase(c, ent.name);
    const toml = fs.readFileSync(path.join(caseDir, "wrangler.toml"), "utf8");
    if (!toml.includes("{{PORT}}")) errors.push("wrangler.toml must use {{PORT}} for the connect port");
    if (errors.length) throw new Error(`${ent.name}: ${errors.join("; ")}`);
    cases.push({ ...c, dir: caseDir });
  }
  return cases;
}

/** Copy a case into `dest` with its port filled in. */
export function stageCase(entry, dest, port) {
  fs.mkdirSync(dest, { recursive: true });
  for (const f of fs.readdirSync(entry.dir)) {
    if (f === "case.json") continue;
    let body = fs.readFileSync(path.join(entry.dir, f), "utf8");
    if (f === "wrangler.toml") body = body.replaceAll("{{PORT}}", String(port));
    fs.writeFileSync(path.join(dest, f), body);
  }
}

// ── the wire check ─────────────────────────────────────────────────

/** Run one step against 127.0.0.1:`port`. Resolves to `{ ok, detail }`. */
export function runStep(port, step, { timeoutMs = 10_000 } = {}) {
  return new Promise((resolve) => {
    const sock = net.connect({ host: "127.0.0.1", port, allowHalfOpen: true });
    let buf = Buffer.alloc(0);
    let waiter = null;
    let ended = false;
    let settled = false;
    const finish = (ok, detail) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.destroy();
      resolve({ ok, detail });
    };
    const timer = setTimeout(
      () => finish(false, `timed out; received ${JSON.stringify(buf.toString())}${ended ? " then EOF" : ""}`),
      timeoutMs,
    );
    const poke = () => waiter && waiter();
    sock.on("data", (d) => {
      buf = Buffer.concat([buf, d]);
      poke();
    });
    sock.on("end", () => {
      ended = true;
      poke();
    });
    sock.on("error", (e) => finish(false, `socket error: ${e.code || e.message}`));
    const until = (pred) =>
      new Promise((res) => {
        waiter = () => pred() && ((waiter = null), res());
        waiter();
      });
    sock.once("connect", async () => {
      for (const [j, x] of step.exchange.entries()) {
        sock.write(x.send);
        if (x.reply === undefined) continue;
        const want = Buffer.from(x.reply);
        await until(() => buf.length >= want.length || ended);
        const got = buf.subarray(0, want.length);
        if (!got.equals(want)) {
          return finish(false, `exchange[${j}]: want ${JSON.stringify(x.reply)}, got ${JSON.stringify(got.toString())}${ended ? " then EOF" : ""}`);
        }
        buf = buf.subarray(want.length);
      }
      if (buf.length || ended) {
        return finish(false, `before FIN: unexpected ${JSON.stringify(buf.toString())}${ended ? " then EOF" : ""}`);
      }
      sock.end();
      await until(() => ended);
      const got = buf.toString();
      if (got !== step.final) return finish(false, `after FIN: want ${JSON.stringify(step.final)}, got ${JSON.stringify(got)}`);
      finish(true, "ok");
    });
  });
}

// ── targets ────────────────────────────────────────────────────────

/** Ask the kernel for a free loopback port. */
export function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

/** The command that serves a staged case for one target. */
export function targetCommand(target, opts, dir, httpPort) {
  if (target === "of") {
    const args = ["dev", dir, "--listen", `127.0.0.1:${httpPort}`, "--no-watch", "--facade-dist", opts.facadeDist];
    if (opts.workerd) args.push("--workerd", opts.workerd, "--allow-unpinned-workerd");
    return { cmd: opts.of, args, cwd: dir };
  }
  if (target === "wrangler") {
    return {
      cmd: opts.wrangler,
      args: ["dev", "--ip", "127.0.0.1", "--port", String(httpPort)],
      cwd: dir,
    };
  }
  throw new Error(`unknown target ${target}`);
}

function startServer(command, logFile) {
  const out = fs.openSync(logFile, "w");
  const child = spawn(command.cmd, command.args, {
    cwd: command.cwd,
    stdio: ["ignore", out, out],
    detached: true,
    env: { ...process.env, WRANGLER_SEND_METRICS: "false", NO_COLOR: "1", CI: "1" },
  });
  fs.closeSync(out);
  let exited = null;
  child.on("exit", (code, signal) => (exited = { code, signal }));
  return {
    exited: () => exited,
    async stop() {
      if (exited) return;
      try {
        process.kill(-child.pid, "SIGINT");
      } catch {}
      const deadline = Date.now() + 5000;
      while (!exited && Date.now() < deadline) await sleep(100);
      if (!exited) {
        try {
          process.kill(-child.pid, "SIGKILL");
        } catch {}
      }
    },
  };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Retry the first step until it passes or the boot budget runs out. */
async function waitReady(server, port, step, budgetMs) {
  const deadline = Date.now() + budgetMs;
  let last = { ok: false, detail: "not started" };
  while (Date.now() < deadline) {
    if (server.exited()) return { ok: false, detail: `server exited (${JSON.stringify(server.exited())})` };
    last = await runStep(port, step, { timeoutMs: 5000 });
    if (last.ok) return last;
    await sleep(500);
  }
  return { ok: false, detail: `not ready in ${budgetMs} ms: ${last.detail}` };
}

async function runCase(entry, target, opts) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), `oftcp-${target}-`));
  const dir = path.join(root, entry.id);
  const port = await freePort();
  const httpPort = await freePort();
  stageCase(entry, dir, port);
  const logFile = path.join(root, "server.log");
  const server = startServer(targetCommand(target, opts, dir, httpPort), logFile);
  const steps = [];
  try {
    const first = await waitReady(server, port, entry.steps[0], opts.bootMs);
    steps.push({ name: entry.steps[0].name, ...first });
    if (first.ok) {
      for (const step of entry.steps.slice(1)) steps.push({ name: step.name, ...(await runStep(port, step)) });
    }
  } finally {
    await server.stop();
  }
  const ok = steps.length === entry.steps.length && steps.every((s) => s.ok);
  let log = "";
  if (!ok) log = fs.readFileSync(logFile, "utf8").split("\n").slice(-30).join("\n");
  if (!opts.keep) fs.rmSync(root, { recursive: true, force: true });
  return { id: entry.id, target, ok, steps, log };
}

export function parseArgs(argv) {
  const opts = { of: null, workerd: null, wrangler: null, only: null, keep: false, bootMs: 90_000, facadeDist: path.join(REPO_ROOT, "facade") };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const val = () => {
      const v = argv[++i];
      if (v === undefined) throw new Error(`${a} needs a value`);
      return v;
    };
    if (a === "--of") opts.of = path.resolve(val());
    else if (a === "--workerd") opts.workerd = path.resolve(val());
    else if (a === "--wrangler") opts.wrangler = path.resolve(val());
    else if (a === "--facade-dist") opts.facadeDist = path.resolve(val());
    else if (a === "--only") opts.only = val().split(",").filter(Boolean);
    else if (a === "--boot-ms") opts.bootMs = Number(val());
    else if (a === "--keep") opts.keep = true;
    else throw new Error(`unknown argument ${a}`);
  }
  if (!opts.of && !opts.wrangler) throw new Error("name at least one target: --of <bin> and/or --wrangler <bin>");
  return opts;
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (e) {
    console.error(`tcp conformance: ${e.message}`);
    process.exit(2);
  }
  let cases = loadCases();
  if (opts.only) cases = cases.filter((c) => opts.only.includes(c.id));
  const targets = [opts.wrangler && "wrangler", opts.of && "of"].filter(Boolean);
  let failed = 0;
  for (const entry of cases) {
    for (const target of targets) {
      const r = await runCase(entry, target, opts);
      console.log(`${r.ok ? "PASS" : "FAIL"}  ${target.padEnd(8)} ${r.id}`);
      for (const s of r.steps) if (!s.ok) console.log(`      ${s.name}: ${s.detail}`);
      if (!r.ok) {
        failed++;
        if (r.log) console.log(r.log.replace(/^/gm, "      | "));
      }
    }
  }
  console.log(`\n${cases.length * targets.length - failed}/${cases.length * targets.length} passed`);
  process.exit(failed ? 1 : 0);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) await main();
