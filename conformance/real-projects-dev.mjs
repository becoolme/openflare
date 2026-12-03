#!/usr/bin/env node
/**
 * conformance/real-projects-dev.mjs — clone every pinned open-source
 * Workers project in real-projects.json, install it, run its build (if
 * any), start `of dev` on it and probe a few routes.
 *
 * This is the "does `of dev` boot real-world code" smoke test. It runs
 * workerd locally through `of dev`; no stack is needed. Projects whose
 * `expect` is "fails" may fail (XFAIL); every other failure makes the
 * exit code 1, so the manifest's `expect` doubles as the gate.
 *
 *   node conformance/real-projects-dev.mjs [--only a,b] [--of target/release/of]
 *
 * See conformance/README.md (real-projects.json) for the manifest fields.
 */
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { loadProjects } from "./run.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.dirname(HERE);

export const DEFAULT_CHECKS = [{ path: "/", status: "<500" }];

// ── pure helpers (unit-tested) ─────────────────────────────────────

/** Does `status` satisfy `want`? `want` is a number (exact), "2xx"-style
 * class, "<N" bound, or an array of those (any match). */
export function statusMatches(want, status) {
  if (Array.isArray(want)) return want.some((w) => statusMatches(w, status));
  if (typeof want === "number") return status === want;
  if (typeof want !== "string") return false;
  let m = /^([1-5])xx$/.exec(want);
  if (m) return Math.floor(status / 100) === Number(m[1]);
  m = /^<(\d{3})$/.exec(want);
  if (m) return status > 0 && status < Number(m[1]);
  return false;
}

/** Pick the install command from the lockfile in `dir` (or null). */
export function installCommand(files) {
  const has = (f) => files.includes(f);
  if (has("pnpm-lock.yaml")) return "pnpm install --frozen-lockfile --config.strict-dep-builds=false";
  if (has("bun.lock") || has("bun.lockb")) return "bun install --frozen-lockfile";
  if (has("yarn.lock")) return "yarn install --frozen-lockfile";
  if (has("package-lock.json")) return "npm ci --no-audit --no-fund";
  if (has("package.json")) return "npm install --no-audit --no-fund";
  return null;
}

/** Final verdict for one project given whether it passed and its expect. */
export function classify(passed, expect) {
  if (expect === "fails") return passed ? "XPASS" : "XFAIL";
  return passed ? "PASS" : "FAIL";
}

export function exitCode(results) {
  return results.some((r) => r.verdict === "FAIL") ? 1 : 0;
}

/** Cache directory name for a repo checkout. */
export function checkoutName(repo, commit) {
  const slug = repo.replace(/^https:\/\/[^/]+\//, "").replace(/\.git$/, "").replace(/[^\w.-]+/g, "__");
  return `${slug}@${commit ? commit.slice(0, 12) : "HEAD"}`;
}

// `of dev` binds unix sockets under <dir>/.vrt; the longest is
// .vrt/work/gen-0/sock/w_<32 hex>.sock (60 bytes) and AF_UNIX allows
// ~100, so a project deeper than this runs from a short clone.
export const SOCKET_SUFFIX = 60;
export const SOCKET_MAX = 100;

export function needsShortDir(realDir) {
  return Buffer.byteLength(realDir) + SOCKET_SUFFIX > SOCKET_MAX;
}

const DEV_KEYS = ["install", "build", "dir", "checks", "env", "ofArgs", "readyTimeoutS"];

/** Validate the optional `dev` block of a real-projects entry. */
export function validateDev(dev, at = "dev") {
  const errors = [];
  if (dev === undefined) return errors;
  if (dev === null || typeof dev !== "object" || Array.isArray(dev)) return [`${at}: must be an object`];
  for (const k of Object.keys(dev)) if (!DEV_KEYS.includes(k)) errors.push(`${at}.${k}: unknown field`);
  for (const k of ["install", "build"])
    if (dev[k] !== undefined && dev[k] !== null && dev[k] !== false && typeof dev[k] !== "string")
      errors.push(`${at}.${k}: must be a command string, false or null`);
  if (dev.dir !== undefined && (typeof dev.dir !== "string" || path.isAbsolute(dev.dir) || dev.dir.split(/[\\/]/).includes("..")))
    errors.push(`${at}.dir: must be a relative path inside the project`);
  if (dev.readyTimeoutS !== undefined && !(Number.isInteger(dev.readyTimeoutS) && dev.readyTimeoutS > 0))
    errors.push(`${at}.readyTimeoutS: must be a positive integer`);
  if (dev.env !== undefined && (typeof dev.env !== "object" || dev.env === null || !Object.values(dev.env).every((v) => typeof v === "string")))
    errors.push(`${at}.env: must be an object of strings`);
  if (dev.ofArgs !== undefined && !(Array.isArray(dev.ofArgs) && dev.ofArgs.every((a) => typeof a === "string")))
    errors.push(`${at}.ofArgs: must be an array of strings`);
  if (dev.checks !== undefined) {
    if (!Array.isArray(dev.checks) || dev.checks.length === 0) errors.push(`${at}.checks: must be a non-empty array`);
    else
      dev.checks.forEach((c, i) => {
        if (typeof c?.path !== "string" || !c.path.startsWith("/")) errors.push(`${at}.checks[${i}].path: must start with /`);
        if (c?.status !== undefined && !statusMatchesShape(c.status)) errors.push(`${at}.checks[${i}].status: number, "2xx", "<500" or array`);
        if (c?.bodyIncludes !== undefined && typeof c.bodyIncludes !== "string") errors.push(`${at}.checks[${i}].bodyIncludes: must be a string`);
        for (const k of Object.keys(c ?? {}))
          if (!["path", "status", "bodyIncludes"].includes(k)) errors.push(`${at}.checks[${i}].${k}: unknown field`);
      });
  }
  return errors;
}

function statusMatchesShape(w) {
  if (Array.isArray(w)) return w.length > 0 && w.every(statusMatchesShape);
  return (Number.isInteger(w) && w >= 100 && w <= 599) || (typeof w === "string" && /^([1-5]xx|<\d{3})$/.test(w));
}

// ── process plumbing ───────────────────────────────────────────────

function sh(cmd, { cwd, env, log, timeoutMs = 15 * 60_000 }) {
  return new Promise((resolve) => {
    fs.appendFileSync(log, `\n$ (cd ${cwd} && ${cmd})\n`);
    const out = fs.openSync(log, "a");
    const child = spawn("bash", ["-c", cmd], { cwd, env, stdio: ["ignore", out, out], detached: true });
    const t = setTimeout(() => killTree(child, "SIGKILL"), timeoutMs);
    child.on("close", (code, sig) => {
      clearTimeout(t);
      fs.closeSync(out);
      resolve(code === 0 ? null : `\`${cmd}\` exited ${code ?? sig}`);
    });
  });
}

function killTree(child, sig) {
  try {
    process.kill(-child.pid, sig);
  } catch {
    try {
      child.kill(sig);
    } catch {}
  }
}

function get(port, p, timeoutMs = 20_000) {
  return new Promise((resolve) => {
    const req = http.get({ host: "127.0.0.1", port, path: p, timeout: timeoutMs }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.length < 64 && chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", (e) => resolve({ status: 0, body: String(e.message) }));
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function tail(file, n = 15) {
  try {
    return fs.readFileSync(file, "utf8").trimEnd().split("\n").slice(-n).join("\n");
  } catch {
    return "";
  }
}

// ── one project ────────────────────────────────────────────────────

async function checkout(p, cache, log) {
  const dir = path.join(cache, "src", checkoutName(p.repo, p.commit));
  if (fs.existsSync(path.join(dir, ".of-checked-out"))) return { dir };
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  const ref = p.commit ?? "HEAD";
  const e =
    (await sh("git init -q", { cwd: dir, log })) ??
    (await sh(`git fetch -q --depth 1 ${p.repo} ${ref}`, { cwd: dir, log })) ??
    (await sh("git -c advice.detachedHead=false checkout -q FETCH_HEAD", { cwd: dir, log }));
  if (e) return { error: `clone: ${e}` };
  fs.writeFileSync(path.join(dir, ".of-checked-out"), "");
  return { dir };
}

async function runProject(p, opts, port) {
  const started = Date.now();
  const logDir = path.join(opts.cache, "logs", p.name);
  fs.rmSync(logDir, { recursive: true, force: true });
  fs.mkdirSync(logDir, { recursive: true });
  const setupLog = path.join(logDir, "setup.log");
  const devLog = path.join(logDir, "dev.log");
  const dev = p.dev ?? {};
  const res = { name: p.name, expect: p.expect, checks: [], logDir };
  const done = (error) => {
    if (error) res.error = error;
    res.passed = !error && res.checks.length > 0 && res.checks.every((c) => c.ok);
    res.verdict = classify(res.passed, p.expect);
    res.seconds = Math.round((Date.now() - started) / 1000);
    return res;
  };

  const co = await checkout(p, opts.cache, setupLog);
  if (co.error) return done(co.error);
  const projDir = path.join(co.dir, p.path ?? "");
  if (!fs.existsSync(projDir)) return done(`path ${p.path} missing in checkout`);
  const env = { ...process.env, ...(dev.env ?? {}), CI: "1" };

  if (!opts.skipInstall) {
    let cmd = dev.install;
    let cwd = projDir;
    if (cmd === undefined) {
      cmd = installCommand(fs.readdirSync(projDir));
      // Monorepo package without its own lockfile: install at the root.
      if (cmd && !/ci |frozen/.test(cmd) && projDir !== co.dir) {
        const rootCmd = installCommand(fs.readdirSync(co.dir));
        if (rootCmd) [cmd, cwd] = [rootCmd, co.dir];
      }
    }
    const marker = path.join(cwd, ".of-installed");
    // The marker alone is not trusted: a wiped node_modules reinstalls.
    if (cmd && !(fs.existsSync(marker) && fs.existsSync(path.join(cwd, "node_modules")))) {
      const e = await sh(cmd, { cwd, env, log: setupLog });
      if (e) return done(`install: ${e}\n${tail(setupLog)}`);
      fs.writeFileSync(marker, cmd);
    }
    if (dev.build) {
      const e = await sh(dev.build, { cwd: projDir, env, log: setupLog });
      if (e) return done(`build: ${e}\n${tail(setupLog)}`);
    }
  }

  let runDir = projDir;
  if (needsShortDir(fs.realpathSync(path.join(projDir, dev.dir ?? ".")))) {
    // Copy-on-write clone where the filesystem supports it (APFS -c,
    // reflink on Linux); a plain copy otherwise.
    runDir = path.join(opts.shortRoot, crypto.createHash("sha1").update(p.name).digest("hex").slice(0, 6));
    fs.rmSync(runDir, { recursive: true, force: true });
    const cp =
      process.platform === "darwin"
        ? `cp -cR "${projDir}" "${runDir}" 2>/dev/null || cp -R "${projDir}" "${runDir}"`
        : `cp -a --reflink=auto "${projDir}" "${runDir}"`;
    const e = await sh(cp, { cwd: opts.shortRoot, log: setupLog });
    if (e) return done(`copy to short dir: ${e}`);
    fs.rmSync(path.join(runDir, dev.dir ?? ".", ".vrt"), { recursive: true, force: true });
    // A workspace member's deps are hoisted to an ancestor's node_modules,
    // which the copy leaves behind: link the nearest one in.
    if (!fs.existsSync(path.join(runDir, "node_modules"))) {
      for (let d = path.dirname(projDir); d.startsWith(co.dir); d = path.dirname(d)) {
        const nm = path.join(d, "node_modules");
        if (fs.existsSync(nm)) {
          fs.symlinkSync(nm, path.join(runDir, "node_modules"));
          break;
        }
        if (d === co.dir) break;
      }
    }
    if (needsShortDir(fs.realpathSync(path.join(runDir, dev.dir ?? "."))))
      return done(`${runDir}: still too long for of dev unix sockets; use a shorter --short-root`);
  }
  const devDir = path.join(runDir, dev.dir ?? ".");
  const args = ["dev", devDir, "--listen", `127.0.0.1:${port}`, "--no-watch", "--no-color", ...(dev.ofArgs ?? []), ...opts.ofArgs];
  fs.writeFileSync(devLog, `$ ${opts.of} ${args.join(" ")}\n`);
  const out = fs.openSync(devLog, "a");
  const child = spawn(opts.of, args, { cwd: devDir, env, stdio: ["ignore", out, out], detached: true });
  let exited = null;
  child.on("exit", (code, sig) => (exited = code ?? sig));
  try {
    const deadline = Date.now() + (dev.readyTimeoutS ?? opts.readyTimeoutS) * 1000;
    let ready = false;
    while (Date.now() < deadline && exited === null) {
      const r = await get(port, "/", 5_000);
      if (r.status !== 0 && r.status !== 503) {
        ready = true;
        break;
      }
      await sleep(1000);
    }
    if (!ready)
      return done(
        `${exited !== null ? `of dev exited (${exited})` : "of dev not ready in time"}\n${tail(devLog)}`,
      );
    for (const c of dev.checks ?? DEFAULT_CHECKS) {
      const want = c.status ?? "<500";
      const r = await get(port, c.path);
      const ok = statusMatches(want, r.status) && (c.bodyIncludes === undefined || r.body.includes(c.bodyIncludes));
      res.checks.push({ path: c.path, want, status: r.status, ok, body: ok ? undefined : r.body.slice(0, 200) });
    }
    return done(res.checks.every((c) => c.ok) ? null : `checks failed\n${tail(devLog)}`);
  } finally {
    killTree(child, "SIGINT");
    for (let i = 0; i < 100 && exited === null; i++) await sleep(100);
    if (exited === null) killTree(child, "SIGKILL");
    fs.closeSync(out);
  }
}

// ── CLI ────────────────────────────────────────────────────────────

const USAGE = `usage: node conformance/real-projects-dev.mjs [options]

Clone each project in conformance/real-projects.json at its pinned
commit, install + build it, run \`of dev\` on it and probe its routes.

  --only <a,b>          run only these project names
  --of <path>           of binary (default: $OF_BIN, target/release/of, then of on PATH)
  --of-arg <arg>        extra argument for \`of dev\` (repeatable, e.g. --allow-unpinned-workerd)
  --cache <dir>         checkouts + logs (default: $OF_REAL_CACHE or ~/.cache/openflare/real-projects)
  --short-root <dir>    where projects too deep for of dev's unix sockets run (default /tmp/of-rp)
  --port <n>            first listen port (default 18700; one per project)
  --ready-timeout <s>   wait for of dev to serve (default 180)
  --skip-install        reuse existing installs/builds
  --report <file>       also write the JSON results here
  --list                print the projects and exit
`;

function parseArgs(argv) {
  const o = { ofArgs: [], port: 18700, readyTimeoutS: 180, only: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const v = () => {
      if (i + 1 >= argv.length) throw new Error(`${a} needs a value`);
      return argv[++i];
    };
    if (a === "--only") o.only = v().split(",").filter(Boolean);
    else if (a === "--of") o.of = v();
    else if (a === "--of-arg") o.ofArgs.push(v());
    else if (a === "--cache") o.cache = v();
    else if (a === "--short-root") o.shortRoot = v();
    else if (a === "--port") o.port = Number(v());
    else if (a === "--ready-timeout") o.readyTimeoutS = Number(v());
    else if (a === "--skip-install") o.skipInstall = true;
    else if (a === "--report") o.report = v();
    else if (a === "--list") o.list = true;
    else if (a === "-h" || a === "--help") o.help = true;
    else throw new Error(`unknown argument ${a}`);
  }
  return o;
}

function defaultOf() {
  if (process.env.OF_BIN) return process.env.OF_BIN;
  const built = path.join(REPO_ROOT, "target", "release", "of");
  return fs.existsSync(built) ? built : "of";
}

export async function main(argv, { log = console.log, errlog = console.error } = {}) {
  let o;
  try {
    o = parseArgs(argv);
  } catch (e) {
    errlog(`${e.message}\n\n${USAGE}`);
    return 2;
  }
  if (o.help) {
    log(USAGE);
    return 0;
  }
  const v = loadProjects(HERE);
  if (!v.ok) {
    errlog(`real-projects.json invalid:\n  ${v.errors.join("\n  ")}`);
    return 2;
  }
  let projects = v.projects;
  if (o.only) {
    const unknown = o.only.filter((n) => !projects.some((p) => p.name === n));
    if (unknown.length) {
      errlog(`unknown project(s): ${unknown.join(", ")}`);
      return 2;
    }
    projects = projects.filter((p) => o.only.includes(p.name));
  }
  if (o.list) {
    for (const p of projects) log(`${p.name}\t${p.expect}\t${p.repo}${p.path ? `/${p.path}` : ""}`);
    return 0;
  }
  o.of ??= defaultOf();
  // A bare name is looked up on PATH; anything with a slash is a file.
  if (o.of.includes("/")) o.of = path.resolve(o.of);
  o.cache = path.resolve(o.cache ?? process.env.OF_REAL_CACHE ?? path.join(os.homedir(), ".cache", "openflare", "real-projects"));
  fs.mkdirSync(o.cache, { recursive: true });
  o.shortRoot = path.resolve(o.shortRoot ?? "/tmp/of-rp");
  fs.mkdirSync(o.shortRoot, { recursive: true });
  log(`of: ${o.of}\ncache: ${o.cache}\n`);

  const results = [];
  for (const [i, p] of projects.entries()) {
    log(`▶ ${p.name} (${p.repo}${p.path ? `/${p.path}` : ""})`);
    let r;
    try {
      r = await runProject(p, o, o.port + i);
    } catch (e) {
      r = { name: p.name, expect: p.expect, checks: [], error: String(e?.stack ?? e), passed: false };
      r.verdict = classify(false, p.expect);
    }
    results.push(r);
    const checks = r.checks.map((c) => `${c.path}=${c.status}${c.ok ? "" : `≠${JSON.stringify(c.want)}`}`).join(" ");
    log(`  ${r.verdict}${r.seconds !== undefined ? ` ${r.seconds}s` : ""} ${checks}`);
    if (r.error && r.verdict !== "XFAIL") log(r.error.replace(/^/gm, "    "));
    if (r.logDir) log(`    logs: ${r.logDir}`);
  }

  const count = (k) => results.filter((r) => r.verdict === k).length;
  log(`\n${count("PASS")} pass, ${count("FAIL")} fail, ${count("XFAIL")} expected-fail, ${count("XPASS")} unexpectedly passing`);
  for (const r of results.filter((r) => r.verdict === "XPASS"))
    log(`  XPASS ${r.name}: consider expect "works" in real-projects.json`);
  if (o.report) fs.writeFileSync(o.report, JSON.stringify({ of: o.of, results }, null, 2));
  return exitCode(results);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  main(process.argv.slice(2)).then((c) => process.exit(c));
}
